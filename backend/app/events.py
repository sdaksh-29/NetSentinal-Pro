"""
NetSentinel Pro — the common network event format.

Every event source (live Scapy capture, the Simulation Lab and the legacy
``/inject`` endpoint) produces :class:`NetworkEvent` objects, so the very same
statistics, topology and detection code processes real and simulated traffic.

Only header metadata is represented — never packet payloads.
"""

from __future__ import annotations

from dataclasses import dataclass

from .netutils import iso, truncate

PROTOCOLS = ("TCP", "UDP", "ICMP", "DNS", "OTHER")
MODES = ("LIVE", "SIMULATION")


@dataclass(slots=True)
class NetworkEvent:
    ts: float                         # epoch seconds (UTC)
    mode: str                         # LIVE | SIMULATION
    protocol: str = "OTHER"           # TCP | UDP | ICMP | DNS | OTHER
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    size: int = 0                     # bytes on the wire
    tcp_flags: str | None = None      # e.g. "S", "SA", "A", "PA", "FA", "R"
    icmp_type: int | None = None
    icmp_code: int | None = None
    dns_query: str | None = None      # DNS question name (needed for DNS-anomaly rules)
    dns_qtype: str | None = None
    dns_is_response: bool = False
    dns_rcode: int | None = None
    kind: str = "packet"              # packet | auth_failure | auth_success | transfer
    transfer_bytes: int | None = None # only for kind == "transfer"
    service: str | None = None        # e.g. "SSH" for authentication events
    info: str = ""                    # short human readable summary (no payload)
    session_id: int | None = None
    scenario: str | None = None
    transport: str | None = None      # underlying L4 for DNS (UDP / TCP)

    # ── TCP flag helpers ────────────────────────────────────────────────
    @property
    def is_syn(self) -> bool:
        """Connection attempt: SYN set, ACK not set."""
        flags = self.tcp_flags
        return bool(flags) and "S" in flags and "A" not in flags

    @property
    def is_synack(self) -> bool:
        flags = self.tcp_flags
        return bool(flags) and "S" in flags and "A" in flags

    @property
    def is_ack_only(self) -> bool:
        """ACK without SYN/RST (completes a handshake or carries data)."""
        flags = self.tcp_flags
        return bool(flags) and "A" in flags and "S" not in flags and "R" not in flags

    @property
    def is_icmp_echo_request(self) -> bool:
        return self.protocol == "ICMP" and self.icmp_type in (8, 128)

    @property
    def byte_count(self) -> int:
        if self.kind == "transfer" and self.transfer_bytes:
            return int(self.transfer_bytes)
        return int(self.size or 0)

    # ── serialisation ───────────────────────────────────────────────────
    def summary(self, event_id: str) -> dict:
        """Compact packet summary sent to the dashboard over the WebSocket."""
        return {
            "id": event_id,
            "mode": self.mode,
            "ts": iso(self.ts),
            "kind": self.kind,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "size": self.byte_count,
            "tcp_flags": self.tcp_flags,
            "info": self.info or self.describe(),
        }

    def describe(self) -> str:
        src = f"{self.src_ip}:{self.src_port}" if self.src_port is not None else str(self.src_ip)
        dst = f"{self.dst_ip}:{self.dst_port}" if self.dst_port is not None else str(self.dst_ip)
        if self.kind == "auth_failure":
            return f"Authentication failure ({self.service or 'service'}) {src} → {dst}"
        if self.kind == "auth_success":
            return f"Authentication success ({self.service or 'service'}) {src} → {dst}"
        if self.kind == "transfer":
            return f"Transfer of {self.byte_count:,} bytes {src} → {dst}"
        if self.protocol == "DNS":
            if self.dns_is_response:
                rcode = "NXDOMAIN" if self.dns_rcode == 3 else f"rcode {self.dns_rcode}"
                return f"DNS response {rcode} {truncate(self.dns_query, 60) or ''}".strip()
            return f"DNS query {self.dns_qtype or ''} {truncate(self.dns_query, 60) or ''}".strip()
        if self.protocol == "ICMP":
            names = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request", 11: "time-exceeded",
                     128: "echo-request", 129: "echo-reply"}
            return f"ICMP {names.get(self.icmp_type, f'type {self.icmp_type}')} {self.src_ip} → {self.dst_ip}"
        if self.protocol == "TCP":
            label = "SYN" if self.is_syn else ("SYN-ACK" if self.is_synack else (self.tcp_flags or ""))
            return f"TCP {label} {src} → {dst}"
        if self.protocol == "UDP":
            return f"UDP {src} → {dst}"
        return f"{self.protocol} {self.src_ip} → {self.dst_ip}"

    def record(self, src_device_id: int | None = None, dst_device_id: int | None = None) -> dict:
        """Column values for ``network_events`` (metadata only)."""
        from .netutils import ts_to_dt

        return {
            "session_id": self.session_id,
            "mode": self.mode,
            "timestamp": ts_to_dt(self.ts),
            "kind": self.kind,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "size": min(self.byte_count, 2_147_483_647),
            "tcp_flags": self.tcp_flags,
            "dns_query": truncate(self.dns_query, 255),
            "info": truncate(self.info or self.describe(), 255),
            "src_device_id": src_device_id,
            "dst_device_id": dst_device_id,
        }
