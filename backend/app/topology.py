"""
NetSentinel Pro — device and link tracking (3D topology + device inventory).

Devices are identified **only by IP address**.  For live traffic the role
(server/client/gateway) is *inferred* from observed behaviour and the basis of
the inference is always recorded; MAC addresses or host names are never
claimed.  Simulated devices use the profiles of the simulated office LAN.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field

from .detector import LRU
from .events import NetworkEvent
from .netutils import IpClassifier, iso

SERVER_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 80, 110, 123, 143, 161, 389, 443, 445, 465, 587, 636, 853, 873,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
}

STATUS_FOR_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "suspicious", "LOW": "suspicious"}


@dataclass
class DeviceState:
    ip: str
    is_internal: bool
    first_seen: float
    last_seen: float
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    events_stored: int = 0
    hostname: str | None = None
    device_type: str = "unknown"
    type_basis: str = "Not enough traffic observed to infer a role"
    profile_locked: bool = False
    is_monitor_host: bool = False
    served_ports: Counter = field(default_factory=Counter)
    initiated: int = 0
    db_id: int | None = None
    dirty: bool = True
    # deltas since the last database flush
    d_packets_sent: int = 0
    d_packets_received: int = 0
    d_bytes_sent: int = 0
    d_bytes_received: int = 0
    d_events: int = 0

    def reset_deltas(self) -> None:
        self.d_packets_sent = self.d_packets_received = 0
        self.d_bytes_sent = self.d_bytes_received = 0
        self.d_events = 0


@dataclass
class EdgeState:
    source: str
    target: str
    first_seen: float
    last_seen: float
    packets: int = 0
    bytes: int = 0
    protocols: set = field(default_factory=set)


class TopologyTracker:
    INACTIVE_AFTER_SECONDS = 300.0
    EDGE_ACTIVE_SECONDS = 30.0
    MAX_DEVICES = 5_000

    def __init__(self, mode: str, classifier: IpClassifier):
        self.mode = mode
        self.classifier = classifier
        self.profiles: dict[str, dict] = {}
        self.gateway_ip: str | None = None
        self.monitor_ips: set[str] = set()
        self.reset()

    #: External addresses become devices only after this many packets, so a
    #: spoofed-source flood (one SYN per fake address) does not flood the inventory.
    EXTERNAL_PROMOTION_PACKETS = 3

    def reset(self) -> None:
        self.devices: dict[str, DeviceState] = {}
        self.edges = LRU(20_000)
        self.candidates = LRU(50_000)  # external ip → packets seen before promotion

    # ── profiles / known roles ─────────────────────────────────────────
    def set_profiles(self, profiles: list[dict]) -> None:
        self.profiles = {p["ip"]: p for p in profiles}
        for device in self.devices.values():
            self._apply_profile(device)

    def set_local_context(self, gateway_ip: str | None, monitor_ips: set[str]) -> None:
        self.gateway_ip = gateway_ip
        self.monitor_ips = set(monitor_ips)
        for device in self.devices.values():
            self._apply_profile(device)

    def _apply_profile(self, device: DeviceState) -> None:
        profile = self.profiles.get(device.ip)
        if profile:
            device.hostname = profile.get("hostname")
            device.device_type = profile.get("device_type", "unknown")
            device.type_basis = profile.get("type_basis", "Simulation profile")
            device.profile_locked = True
        elif self.gateway_ip and device.ip == self.gateway_ip:
            device.device_type = "gateway"
            device.type_basis = "Default gateway in the operating-system routing table"
            device.profile_locked = True
        elif device.ip in self.monitor_ips:
            device.device_type = "client"
            device.type_basis = "IP address of the monitoring interface (this computer)"
            device.is_monitor_host = True
            device.profile_locked = True
        device.dirty = True

    # ── observation ────────────────────────────────────────────────────
    def _device(self, ip: str, ts: float) -> tuple[DeviceState | None, bool]:
        device = self.devices.get(ip)
        if device is not None:
            return device, False
        if len(self.devices) >= self.MAX_DEVICES:
            return None, False
        if ip not in self.profiles and not self.classifier.is_internal(ip):
            seen = self.candidates.get(ip, 0) + 1
            if seen < self.EXTERNAL_PROMOTION_PACKETS:
                self.candidates.put(ip, seen)
                return None, False
            self.candidates.pop(ip, None)
        device = DeviceState(ip=ip, is_internal=self.classifier.is_internal(ip), first_seen=ts, last_seen=ts)
        self._apply_profile(device)
        self.devices[ip] = device
        return device, True

    def observe(self, ev: NetworkEvent) -> list[DeviceState]:
        """Update devices/links from one event; returns devices seen for the first time."""
        if not ev.src_ip or not ev.dst_ip:
            return []
        created: list[DeviceState] = []
        nbytes = ev.byte_count
        src = dst = None
        if self.classifier.is_host(ev.src_ip):
            src, new = self._device(ev.src_ip, ev.ts)
            if src is not None:
                src.last_seen = max(src.last_seen, ev.ts)
                src.packets_sent += 1
                src.bytes_sent += nbytes
                src.d_packets_sent += 1
                src.d_bytes_sent += nbytes
                src.dirty = True
                if new:
                    created.append(src)
        # A destination only becomes a device once it has itself sent traffic: probing a
        # non-existent address (ping sweep, port scan) must not invent hosts.
        dst = self.devices.get(ev.dst_ip) if self.classifier.is_host(ev.dst_ip) else None
        if dst is not None:
            dst.last_seen = max(dst.last_seen, ev.ts)
            dst.packets_received += 1
            dst.bytes_received += nbytes
            dst.d_packets_received += 1
            dst.d_bytes_received += nbytes
            dst.dirty = True
        if src is not None and dst is not None:
            edge = self.edges.get_or_create(
                (src.ip, dst.ip), lambda: EdgeState(src.ip, dst.ip, first_seen=ev.ts, last_seen=ev.ts)
            )
            edge.packets += 1
            edge.bytes += nbytes
            edge.protocols.add(ev.protocol)
            edge.last_seen = max(edge.last_seen, ev.ts)

        # Evidence for role inference (live devices only).
        if src is not None and not src.profile_locked:
            if ev.protocol == "TCP":
                if ev.is_synack and ev.src_port is not None:
                    src.served_ports[ev.src_port] += 1
                elif ev.is_syn:
                    src.initiated += 1
            elif ev.protocol in ("UDP", "DNS") and ev.src_port is not None and ev.dst_port is not None:
                if ev.src_port in SERVER_PORTS and ev.dst_port >= 1024:
                    src.served_ports[ev.src_port] += 1
                elif ev.dst_port in SERVER_PORTS and ev.src_port >= 1024:
                    src.initiated += 1
            self._infer(src)
        return created

    @staticmethod
    def _infer(device: DeviceState) -> None:
        if device.served_ports:
            port, count = device.served_ports.most_common(1)[0]
            device_type, basis = "server", f"Inferred: responded to connections on port {port} ({count}x)"
        elif device.initiated:
            device_type, basis = "client", "Inferred: initiates connections to other hosts"
        else:
            return
        if device.device_type != device_type or device.type_basis != basis:
            device.device_type, device.type_basis = device_type, basis
            device.dirty = True

    def count_stored_event(self, ev: NetworkEvent) -> None:
        for ip in (ev.src_ip, ev.dst_ip):
            device = self.devices.get(ip) if ip else None
            if device is not None:
                device.events_stored += 1
                device.d_events += 1
                device.dirty = True

    # ── views ──────────────────────────────────────────────────────────
    def status_of(self, device: DeviceState, alert_summary: dict, now: float) -> str:
        entry = alert_summary.get(device.ip)
        if entry:
            return STATUS_FOR_SEVERITY[entry[0]]
        if now - device.last_seen > self.INACTIVE_AFTER_SECONDS:
            return "inactive"
        return "normal"

    def node(self, device: DeviceState, alert_summary: dict, now: float) -> dict:
        entry = alert_summary.get(device.ip)
        return {
            "id": device.ip,
            "ip": device.ip,
            "label": device.hostname or device.ip,
            "hostname": device.hostname,
            "device_type": device.device_type,
            "type_basis": device.type_basis,
            "is_internal": device.is_internal,
            "status": self.status_of(device, alert_summary, now),
            "active": now - device.last_seen <= self.INACTIVE_AFTER_SECONDS,
            "first_seen": iso(device.first_seen),
            "last_seen": iso(device.last_seen),
            "packets": device.packets_sent + device.packets_received,
            "bytes": device.bytes_sent + device.bytes_received,
            "packets_sent": device.packets_sent,
            "packets_received": device.packets_received,
            "bytes_sent": device.bytes_sent,
            "bytes_received": device.bytes_received,
            "alert_count": entry[1] if entry else 0,
            "max_severity": entry[0] if entry else None,
            "is_monitor_host": device.is_monitor_host,
            "device_id": device.db_id,
        }

    def build(
        self,
        alert_summary: dict[str, tuple[str, int]],
        edge_alerts: dict[tuple[str, str], str],
        now: float | None = None,
        max_nodes: int = 60,
        max_edges: int = 150,
    ) -> dict:
        now = now if now is not None else time.time()
        devices = list(self.devices.values())
        flagged = [d for d in devices if d.ip in alert_summary]
        others = sorted(
            (d for d in devices if d.ip not in alert_summary),
            key=lambda d: (now - d.last_seen > 600, -(d.packets_sent + d.packets_received)),
        )
        selected = flagged[:max_nodes] + others[: max(0, max_nodes - len(flagged))]
        selected_ips = {d.ip for d in selected}
        nodes = [self.node(d, alert_summary, now) for d in selected]

        edges = [e for e in list(self.edges.values()) if e.source in selected_ips and e.target in selected_ips]
        edges.sort(key=lambda e: (now - e.last_seen > 60, -e.packets))
        edge_items = []
        for edge in edges[:max_edges]:
            active = now - edge.last_seen <= self.EDGE_ACTIVE_SECONDS
            severity = edge_alerts.get((edge.source, edge.target)) or edge_alerts.get((edge.target, edge.source))
            status = STATUS_FOR_SEVERITY[severity] if severity else ("normal" if active else "inactive")
            edge_items.append(
                {
                    "id": f"{edge.source}>{edge.target}",
                    "source": edge.source,
                    "target": edge.target,
                    "packets": edge.packets,
                    "bytes": edge.bytes,
                    "protocols": sorted(edge.protocols),
                    "first_seen": iso(edge.first_seen),
                    "last_seen": iso(edge.last_seen),
                    "active": active,
                    "status": status,
                }
            )
        return {
            "mode": self.mode,
            "generated_at": iso(now),
            "nodes": nodes,
            "edges": edge_items,
            "truncated": len(devices) > len(selected),
            "total_nodes": len(devices),
        }

    def peers_of(self, ip: str, limit: int = 20) -> list[dict]:
        peers: dict[str, dict] = {}
        for edge in list(self.edges.values()):
            if edge.source == ip:
                other, direction = edge.target, "outbound"
            elif edge.target == ip:
                other, direction = edge.source, "inbound"
            else:
                continue
            entry = peers.setdefault(other, {"ip": other, "packets": 0, "bytes": 0, "directions": set()})
            entry["packets"] += edge.packets
            entry["bytes"] += edge.bytes
            entry["directions"].add(direction)
        ranked = sorted(peers.values(), key=lambda p: p["bytes"], reverse=True)[:limit]
        for entry in ranked:
            dirs = entry.pop("directions")
            entry["direction"] = "both" if len(dirs) == 2 else next(iter(dirs))
        return ranked
