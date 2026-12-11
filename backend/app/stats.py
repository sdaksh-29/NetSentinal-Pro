"""
NetSentinel Pro — real-time traffic statistics (one instance per mode).

Every packet/event updates these counters; nothing here is stored per packet.
The dashboard receives a compact copy every second over the WebSocket and
10-second aggregates are persisted as ``traffic_snapshots`` for history.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass

from .detector import LRU
from .events import NetworkEvent
from .netutils import iso

PROTOCOL_KEYS = ("TCP", "UDP", "ICMP", "DNS", "OTHER")


@dataclass
class Bucket:
    """Counters for one time bucket (1 s for the live series, 10 s for snapshots)."""

    t: int
    packets: int = 0
    bytes: int = 0
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    dns: int = 0
    other: int = 0
    inbound_bytes: int = 0
    outbound_bytes: int = 0
    internal_bytes: int = 0

    def add(self, protocol_key: str, nbytes: int, direction: str) -> None:
        self.packets += 1
        self.bytes += nbytes
        setattr(self, protocol_key, getattr(self, protocol_key) + 1)
        if direction == "inbound":
            self.inbound_bytes += nbytes
        elif direction == "outbound":
            self.outbound_bytes += nbytes
        else:
            self.internal_bytes += nbytes

    def point(self) -> dict:
        return {
            "t": iso(self.t),
            "packets": self.packets,
            "bytes": self.bytes,
            "tcp": self.tcp,
            "udp": self.udp,
            "icmp": self.icmp,
            "dns": self.dns,
            "other": self.other,
            "inbound_bytes": self.inbound_bytes,
            "outbound_bytes": self.outbound_bytes,
        }


class TrafficStats:
    HISTORY_SECONDS = 300
    SERIES_POINTS = 120
    FLOW_IDLE_SECONDS = 60.0
    TOP_N = 10

    def __init__(self, mode: str):
        self.mode = mode
        self.reset()

    def reset(self, session_id: int | None = None) -> None:
        self.session_id = session_id
        self.active = False
        self.packets_total = 0
        self.bytes_total = 0
        self.protocols = {key: 0 for key in PROTOCOL_KEYS}
        self.inbound_bytes = 0
        self.outbound_bytes = 0
        self.internal_bytes = 0
        self.sources = LRU(5_000)        # ip → [packets, bytes]
        self.destinations = LRU(5_000)   # ip → [packets, bytes]
        self.seconds: deque[Bucket] = deque(maxlen=self.HISTORY_SECONDS)
        self.flows = LRU(100_000)        # flow key → last seen (ordered by recency)
        self.events_stored = 0
        self.events_sampled_out = 0
        self.alerts = 0
        self._snapshot: Bucket | None = None
        self._snapshot_start: float | None = None

    # ── updates ────────────────────────────────────────────────────────
    def _bucket(self, ts: float) -> Bucket:
        second = int(ts)
        seconds = self.seconds
        if seconds:
            last = seconds[-1]
            if last.t == second:
                return last
            if second < last.t:
                for bucket in reversed(seconds):
                    if bucket.t == second:
                        return bucket
                return last
            for missing in range(max(last.t + 1, second - self.HISTORY_SECONDS), second):
                seconds.append(Bucket(missing))
        bucket = Bucket(second)
        seconds.append(bucket)
        return bucket

    def add(self, ev: NetworkEvent, direction: str) -> bool:
        """Account for one event. Returns True when it opens a new flow."""
        nbytes = ev.byte_count
        key = ev.protocol.lower() if ev.protocol in PROTOCOL_KEYS else "other"
        self.packets_total += 1
        self.bytes_total += nbytes
        self.protocols[key.upper()] += 1
        if direction == "inbound":
            self.inbound_bytes += nbytes
        elif direction == "outbound":
            self.outbound_bytes += nbytes
        else:
            self.internal_bytes += nbytes
        self._bucket(ev.ts).add(key, nbytes, direction)
        if self._snapshot is None:
            self._snapshot = Bucket(int(ev.ts))
            self._snapshot_start = ev.ts
        self._snapshot.add(key, nbytes, direction)

        if ev.src_ip:
            entry = self.sources.get_or_create(ev.src_ip, lambda: [0, 0])
            entry[0] += 1
            entry[1] += nbytes
        if ev.dst_ip:
            entry = self.destinations.get_or_create(ev.dst_ip, lambda: [0, 0])
            entry[0] += 1
            entry[1] += nbytes

        if ev.protocol in ("TCP", "UDP", "DNS") and ev.src_port is not None:
            flow_key = (ev.protocol, ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port)
            reverse = (ev.protocol, ev.dst_ip, ev.dst_port, ev.src_ip, ev.src_port)
        elif ev.protocol == "ICMP":
            flow_key = ("ICMP", ev.src_ip, ev.dst_ip)
            reverse = ("ICMP", ev.dst_ip, ev.src_ip)
        else:
            return False
        last = self.flows.get(flow_key)
        if last is None:
            last = self.flows.get(reverse)
            if last is not None:
                flow_key = reverse
        self.flows.put(flow_key, ev.ts)
        return last is None or ev.ts - last > self.FLOW_IDLE_SECONDS

    # ── views ──────────────────────────────────────────────────────────
    def rates(self, now: float | None = None) -> tuple[float, float]:
        """(packets per second, bits per second) averaged over the last 5 complete seconds."""
        now_second = int(now if now is not None else time.time())
        window = [b for b in self.seconds if now_second - 5 <= b.t < now_second]
        packets = sum(b.packets for b in window)
        nbytes = sum(b.bytes for b in window)
        return packets / 5.0, nbytes * 8 / 5.0

    def active_connections(self, now: float | None = None) -> int:
        now = now if now is not None else time.time()
        limit = now - self.FLOW_IDLE_SECONDS
        flows = self.flows
        while flows:
            oldest_key = next(iter(flows))
            if flows[oldest_key] >= limit:
                break
            flows.popitem(last=False)
        return len(flows)

    @staticmethod
    def _top(counter: LRU, n: int) -> list[dict]:
        ranked = sorted(counter.items(), key=lambda item: item[1][1], reverse=True)[:n]
        return [{"ip": ip, "packets": value[0], "bytes": value[1]} for ip, value in ranked]

    def series(self, now: float | None = None, points: int | None = None) -> list[dict]:
        now_second = int(now if now is not None else time.time())
        points = points or self.SERIES_POINTS
        complete = [b for b in self.seconds if b.t < now_second]
        return [b.point() for b in complete[-points:]]

    def last_point(self, now: float | None = None) -> dict:
        now_second = int(now if now is not None else time.time())
        for bucket in reversed(self.seconds):
            if bucket.t == now_second - 1:
                return bucket.point()
            if bucket.t < now_second - 1:
                break
        return Bucket(now_second - 1).point()

    def to_dict(self, include_series: bool = True, now: float | None = None) -> dict:
        now = now if now is not None else time.time()
        pps, bps = self.rates(now) if self.active else (0.0, 0.0)
        data = {
            "mode": self.mode,
            "active": self.active,
            "session_id": self.session_id,
            "packets_total": self.packets_total,
            "bytes_total": self.bytes_total,
            "packets_per_second": round(pps, 1),
            "throughput_bps": round(bps, 1),
            "protocols": dict(self.protocols),
            "inbound_bytes": self.inbound_bytes,
            "outbound_bytes": self.outbound_bytes,
            "internal_bytes": self.internal_bytes,
            "active_connections": self.active_connections(now) if self.active else 0,
            "top_sources": self._top(self.sources, self.TOP_N),
            "top_destinations": self._top(self.destinations, self.TOP_N),
            "events_stored": self.events_stored,
            "events_sampled_out": self.events_sampled_out,
            "alerts": self.alerts,
        }
        if include_series:
            data["series"] = self.series(now)
        else:
            data["point"] = self.last_point(now)
        return data

    def take_snapshot(self) -> tuple[float, Bucket] | None:
        """Return and reset the counters accumulated since the previous snapshot."""
        if self._snapshot is None or self._snapshot.packets == 0:
            return None
        snap, start = self._snapshot, self._snapshot_start or time.time()
        self._snapshot = None
        self._snapshot_start = None
        return start, snap
