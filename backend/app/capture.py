"""
NetSentinel Pro — passive live packet capture (Scapy).

* Uses ``AsyncSniffer(store=False)`` — packets are parsed into metadata and
  immediately discarded; payloads are never read or stored.
* No packet is ever sent: no injection, no ARP spoofing, no scanning.
* Promiscuous mode is off unless the operator explicitly enables it.
* Only safe BPF presets are offered (no free-form filter strings).
* Capability detection explains *why* capture is unavailable (Npcap missing
  on Windows, missing root/CAP_NET_RAW on Linux, Scapy missing …).
"""

from __future__ import annotations

import ctypes
import logging
import os
import platform
import socket
import subprocess
import threading
import time
from collections import deque
from typing import Callable

from .events import NetworkEvent

logger = logging.getLogger("netsentinel.capture")

BPF_PRESETS: dict[str, str | None] = {
    "all": None,
    "ip": "ip or ip6",
    "tcp": "tcp",
    "udp": "udp",
    "dns": "port 53",
    "icmp": "icmp or icmp6",
}

WINDOWS_HELP = (
    "Install Npcap from https://npcap.com (default options; 'WinPcap API-compatible mode' recommended), "
    "then restart NetSentinel Pro. If you selected 'Restrict Npcap driver's access to Administrators only' "
    "during installation, start the backend from an Administrator command prompt."
)
LINUX_HELP = (
    "Run the backend with root privileges (sudo) or grant the Python interpreter the capture capability: "
    "sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))"
)
MAC_HELP = "Run the backend with sudo, or give your user read access to /dev/bpf* (e.g. via Wireshark's ChmodBPF)."


class CaptureError(Exception):
    def __init__(self, code: str, message: str, help_text: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.help = help_text


_scapy_lock = threading.Lock()
_scapy_state: dict = {}


def _load_scapy() -> dict:
    """Import Scapy once (it is slow to import and prints warnings)."""
    with _scapy_lock:
        if _scapy_state:
            return _scapy_state
        try:
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            logging.getLogger("scapy.loading").setLevel(logging.ERROR)
            import scapy  # noqa: F401
            from scapy.config import conf

            # Load the protocol layers *before* any socket is opened so that captured frames are
            # dissected as Ethernet/IP/TCP/UDP/ICMP/DNS (otherwise they would only be raw bytes).
            import scapy.layers.dns  # noqa: F401
            import scapy.layers.inet  # noqa: F401
            import scapy.layers.inet6  # noqa: F401
            import scapy.layers.l2  # noqa: F401

            _scapy_state.update(ok=True, conf=conf, version=getattr(scapy, "VERSION", "unknown"), error=None)
        except Exception as exc:  # pragma: no cover - depends on installation
            _scapy_state.update(ok=False, conf=None, version=None, error=str(exc))
        return _scapy_state


def _is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _linux_can_capture() -> bool:
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # type: ignore[attr-defined]
        sock.close()
        return True
    except (PermissionError, OSError, AttributeError):
        return False


def detect_capabilities() -> dict:
    """Describe whether live capture can work on this machine and why not."""
    system = platform.system()
    info = {
        "available": False,
        "reason": None,
        "help": None,
        "platform": system,
        "npcap_installed": None,
        "privileged": False,
        "scapy_version": None,
    }
    state = _load_scapy()
    if not state.get("ok"):
        info["reason"] = f"Scapy could not be loaded: {state.get('error')}"
        info["help"] = "Install the backend requirements: pip install -r backend/requirements.txt"
        return info
    info["scapy_version"] = state.get("version")
    conf = state["conf"]
    if system == "Windows":
        info["privileged"] = _is_windows_admin()
        info["npcap_installed"] = bool(getattr(conf, "use_npcap", False))
        if not getattr(conf, "use_pcap", False):
            info["reason"] = "Npcap (packet capture driver) is not installed or could not be loaded."
            info["help"] = WINDOWS_HELP
            return info
        info["available"] = True
        info["reason"] = None if info["npcap_installed"] else "WinPcap detected (Npcap is recommended)."
        return info
    if system == "Linux":
        info["privileged"] = os.geteuid() == 0 or _linux_can_capture()
        if not info["privileged"]:
            info["reason"] = "Packet capture requires root privileges or the CAP_NET_RAW capability."
            info["help"] = LINUX_HELP
            return info
        info["available"] = True
        return info
    if system == "Darwin":
        info["privileged"] = os.geteuid() == 0 or os.access("/dev/bpf0", os.R_OK)
        if not info["privileged"]:
            info["reason"] = "Packet capture requires access to /dev/bpf (run with sudo)."
            info["help"] = MAC_HELP
            return info
        info["available"] = True
        return info
    info["reason"] = f"Live capture is not supported on {system}."
    return info


def _iface_ips(iface) -> list[str]:
    ips: list[str] = []
    raw = getattr(iface, "ips", None)
    if isinstance(raw, dict):
        for version in (4, 6):
            ips.extend(str(ip) for ip in raw.get(version, []) if ip)
    ip = getattr(iface, "ip", None)
    if ip and ip not in ips:
        ips.insert(0, str(ip))
    return [ip for ip in ips if ip and ip != "0.0.0.0"]


def _linux_default_route() -> tuple[str | None, str | None]:
    """(interface, gateway) of the IPv4 default route from /proc/net/route (no privileges needed)."""
    try:
        with open("/proc/net/route", encoding="ascii") as handle:
            for line in handle.readlines()[1:]:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gateway = socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
                    return fields[0], (gateway if gateway != "0.0.0.0" else None)
    except (OSError, ValueError):
        pass
    return None, None


def _os_interfaces() -> list[dict]:
    """Fallback interface list from the operating system (used when Scapy lists nothing, e.g. without root)."""
    names: list[str] = []
    addresses: dict[str, list[str]] = {}
    if platform.system() == "Linux" and os.path.isdir("/sys/class/net"):
        names = sorted(os.listdir("/sys/class/net"))
        try:
            output = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=3).stdout
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
                    addresses.setdefault(parts[1], []).append(parts[3].split("/")[0])
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            names = [name for _, name in socket.if_nameindex()]
        except (OSError, AttributeError):
            names = []
    return [{"name": n, "description": n, "ips": addresses.get(n, [])} for n in names]


def list_interfaces() -> dict:
    """Interfaces visible to Scapy (works even without capture privileges)."""
    state = _load_scapy()
    conf = state.get("conf") if state.get("ok") else None
    ifaces = _scapy_interfaces(conf) if conf is not None else []
    default = getattr(conf, "iface", None) if conf is not None else None
    default_name = getattr(default, "name", None) or (str(default) if default else None)
    if not ifaces:
        os_items = _os_interfaces()
        route_iface, _gateway = _linux_default_route() if platform.system() == "Linux" else (None, None)
        default_name = default_name or route_iface
        items = []
        for item in os_items:
            ips = item["ips"]
            items.append({
                **item,
                "is_default": item["name"] == default_name,
                "is_loopback": item["name"] in ("lo", "lo0")
                or "loopback" in item["name"].lower()
                or any(ip.startswith("127.") or ip == "::1" for ip in ips),
            })
        items.sort(key=lambda i: (not i["is_default"], i["is_loopback"], i["name"].lower()))
        return {"default_interface": default_name, "interfaces": items, "source": "os"}
    items = []
    for iface in ifaces:
        name = getattr(iface, "name", None) or str(iface)
        ips = _iface_ips(iface)
        is_loopback = name in ("lo", "lo0") or "loopback" in (getattr(iface, "description", "") or "").lower() or any(
            ip.startswith("127.") or ip == "::1" for ip in ips
        )
        items.append(
            {
                "name": name,
                "description": getattr(iface, "description", "") or name,
                "ips": ips,
                "is_default": name == default_name,
                "is_loopback": bool(is_loopback),
            }
        )
    items.sort(key=lambda i: (not i["is_default"], i["is_loopback"], i["name"].lower()))
    return {"default_interface": default_name, "interfaces": items, "source": "scapy"}


def _scapy_interfaces(conf) -> list:
    """Working interfaces first, then every other interface Scapy knows (e.g. loopback)."""
    found: list = []
    try:
        from scapy.interfaces import get_working_ifaces

        found = list(get_working_ifaces())
    except Exception:  # pragma: no cover - depends on OS
        logger.debug("get_working_ifaces failed", exc_info=True)
    try:
        names = {getattr(i, "name", None) for i in found}
        found += [i for i in conf.ifaces.values() if getattr(i, "name", None) not in names]
    except Exception:  # pragma: no cover
        logger.debug("conf.ifaces unavailable", exc_info=True)
    return found


def resolve_interface(name: str):
    """Return the Scapy interface for a name/description (or the plain OS name), or raise."""
    state = _load_scapy()
    if not state.get("ok"):
        raise CaptureError("CAPTURE_UNAVAILABLE", "Scapy is not available")
    for iface in _scapy_interfaces(state["conf"]):
        if name in (getattr(iface, "name", None), getattr(iface, "description", None), getattr(iface, "network_name", None)):
            return iface
    if name in {item["name"] for item in _os_interfaces()}:
        return name  # Scapy also accepts a plain interface name
    raise CaptureError("INTERFACE_NOT_FOUND", f"Network interface '{name}' was not found.")


def default_gateway() -> str | None:
    state = _load_scapy()
    if state.get("ok") and getattr(state["conf"], "route", None) is not None:
        try:
            gateway = state["conf"].route.route("0.0.0.0")[2]
            if gateway and gateway != "0.0.0.0":
                return gateway
        except Exception:  # pragma: no cover
            pass
    if platform.system() == "Linux":
        return _linux_default_route()[1]
    return None


# ── packet → metadata ───────────────────────────────────────────────────────
_layers: dict = {}


def _scapy_layers() -> dict:
    if not _layers:
        from scapy.layers.dns import DNS
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        try:
            from scapy.layers.dns import dnsqtypes
        except ImportError:  # pragma: no cover
            dnsqtypes = {}
        _layers.update(IP=IP, IPv6=IPv6, TCP=TCP, UDP=UDP, ICMP=ICMP, DNS=DNS, dnsqtypes=dnsqtypes)
    return _layers


def parse_packet(pkt, mode: str = "LIVE", session_id: int | None = None) -> NetworkEvent | None:
    """Extract header metadata from a Scapy packet. Never touches payload bytes."""
    layers = _scapy_layers()
    IP, IPv6, TCP, UDP, ICMP, DNS = (layers[k] for k in ("IP", "IPv6", "TCP", "UDP", "ICMP", "DNS"))
    ts = float(getattr(pkt, "time", time.time()))
    size = len(pkt)
    if pkt.haslayer(IP):
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        src, dst = ip.src, ip.dst
    else:
        return NetworkEvent(ts=ts, mode=mode, protocol="OTHER", size=size, session_id=session_id, info=pkt.name or "Non-IP frame")

    ev = NetworkEvent(ts=ts, mode=mode, src_ip=src, dst_ip=dst, size=size, session_id=session_id)
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        ev.protocol, ev.src_port, ev.dst_port, ev.tcp_flags = "TCP", int(tcp.sport), int(tcp.dport), str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        ev.protocol, ev.src_port, ev.dst_port = "UDP", int(udp.sport), int(udp.dport)
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        ev.protocol, ev.icmp_type, ev.icmp_code = "ICMP", int(icmp.type), int(icmp.code)
    elif getattr(ip, "nh", None) == 58:  # ICMPv6
        payload = ip.payload
        ev.protocol = "ICMP"
        ev.icmp_type = int(getattr(payload, "type", -1))
        ev.icmp_code = int(getattr(payload, "code", 0) or 0)

    if ev.protocol in ("TCP", "UDP") and pkt.haslayer(DNS) and 53 in (ev.src_port, ev.dst_port):
        try:
            dns = pkt[DNS]
            qd = dns.qd
            question = qd[0] if isinstance(qd, list) and qd else (qd if qd is not None and not isinstance(qd, list) else None)
            if question is not None:
                qname = question.qname
                if isinstance(qname, bytes):
                    qname = qname.decode("ascii", errors="replace")
                ev.transport = ev.protocol
                ev.protocol = "DNS"
                ev.dns_query = str(qname).rstrip(".")[:255]
                ev.dns_qtype = layers["dnsqtypes"].get(int(question.qtype), str(question.qtype))
                ev.dns_is_response = bool(dns.qr)
                ev.dns_rcode = int(dns.rcode) if dns.qr else None
        except Exception:  # malformed DNS → keep as plain UDP/TCP metadata
            pass
    ev.info = ev.describe()
    return ev


# ── live capture controller (sniffer thread) ────────────────────────────────
class LiveCapture:
    """Wraps Scapy's AsyncSniffer; packets are converted to metadata in the sniffer thread."""

    def __init__(self):
        self.sniffer = None
        self.buffer: deque[NetworkEvent] = deque(maxlen=200_000)
        self.session_id: int | None = None
        self.packets_captured = 0
        self.parse_errors = 0
        self.dropped = 0
        self.dedupe = False  # Linux loopback delivers every packet twice (outgoing + incoming)
        self._last_signature = None
        self._last_ts = 0.0
        self._started = threading.Event()

    def _on_packet(self, pkt) -> None:
        try:
            ev = parse_packet(pkt, "LIVE", self.session_id)
        except Exception:
            self.parse_errors += 1
            return
        if ev is None:
            return
        if self.dedupe:
            signature = (ev.protocol, ev.src_ip, ev.dst_ip, ev.src_port, ev.dst_port, ev.tcp_flags, ev.size)
            if signature == self._last_signature and abs(ev.ts - self._last_ts) < 0.001:
                return
            self._last_signature, self._last_ts = signature, ev.ts
        self.packets_captured += 1
        if len(self.buffer) >= self.buffer.maxlen:
            self.dropped += 1
        self.buffer.append(ev)

    def drain(self, limit: int = 20_000) -> list[NetworkEvent]:
        events = []
        buffer = self.buffer
        while buffer and len(events) < limit:
            events.append(buffer.popleft())
        return events

    @property
    def running(self) -> bool:
        return bool(self.sniffer is not None and self.sniffer.thread is not None and self.sniffer.thread.is_alive())

    @property
    def error(self) -> Exception | None:
        return getattr(self.sniffer, "exception", None) if self.sniffer is not None else None

    def start(self, iface, preset: str, promiscuous: bool, session_id: int) -> None:
        from scapy.sendrecv import AsyncSniffer

        self.session_id = session_id
        self.packets_captured = 0
        self.parse_errors = 0
        self.dropped = 0
        self.buffer.clear()
        self._started.clear()
        name = str(getattr(iface, "name", iface) or "")
        description = str(getattr(iface, "description", "") or "")
        network_name = str(getattr(iface, "network_name", "") or "")
        self.dedupe = name in ("lo", "lo0") or "loopback" in (description + network_name).lower()
        self._last_signature = None
        bpf = BPF_PRESETS.get(preset)
        kwargs = dict(iface=iface, prn=self._on_packet, store=False, promisc=promiscuous, started_callback=self._started.set)
        if bpf:
            kwargs["filter"] = bpf
        self.sniffer = AsyncSniffer(**kwargs)
        self.sniffer.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._started.is_set():
                return
            if self.sniffer.exception is not None or not self.sniffer.thread.is_alive():
                break
            time.sleep(0.05)
        exc = self.sniffer.exception
        self.sniffer = None
        if exc is None:
            raise CaptureError("CAPTURE_UNAVAILABLE", "The packet sniffer did not start within 5 seconds.")
        raise self._translate(exc)

    @staticmethod
    def _translate(exc: Exception) -> CaptureError:
        text = str(exc) or exc.__class__.__name__
        system = platform.system()
        help_text = WINDOWS_HELP if system == "Windows" else (MAC_HELP if system == "Darwin" else LINUX_HELP)
        lowered = text.lower()
        permission_markers = ("permission", "operation not permitted", "access is denied", "access denied")
        if isinstance(exc, PermissionError) or any(marker in lowered for marker in permission_markers):
            return CaptureError("PERMISSION_DENIED", f"Permission denied while opening the interface: {text}", help_text)
        if "winpcap" in lowered or "npcap" in lowered or "libpcap" in lowered:
            return CaptureError("CAPTURE_UNAVAILABLE", f"Packet capture driver problem: {text}", WINDOWS_HELP)
        if "filter" in lowered or "tcpdump" in lowered:
            return CaptureError(
                "CAPTURE_UNAVAILABLE",
                f"The capture filter could not be applied ({text}). Try the 'all' filter preset.",
                help_text,
            )
        return CaptureError("CAPTURE_UNAVAILABLE", f"Could not start packet capture: {text}", help_text)

    def stop(self, timeout: float = 3.0) -> None:
        sniffer, self.sniffer = self.sniffer, None
        if sniffer is None:
            return

        def _stop():
            try:
                sniffer.stop(join=True)
            except Exception:
                pass

        stopper = threading.Thread(target=_stop, name="sniffer-stop", daemon=True)
        stopper.start()
        stopper.join(timeout)
        if stopper.is_alive():  # pragma: no cover - only with unresponsive drivers
            logger.warning("Sniffer thread did not stop within %.1f s; it will exit with the process", timeout)


CaptureCallback = Callable[[list[NetworkEvent]], None]
