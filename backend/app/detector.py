"""
NetSentinel Pro — Threat Detection Engine
=========================================

Upgraded from the original ``detector.py`` (which had three rules and used
wall-clock time).  The engine is a set of independent, explainable,
rule-based modules that all consume the same :class:`~app.events.NetworkEvent`
stream, whether it comes from live capture or from the Simulation Lab:

* **A. Port scanning** — many ports on one host / one port on many hosts
* **B. Brute-force patterns** — authentication failures (when an auth event
  source exists) and repeated connections to login services
* **C. Suspicious outbound traffic** — volume, large transfers, destination
  fan-out, repeated connections to unusual destinations (indicators only)
* **D. SYN flood indicators** — SYN rate + incomplete handshake ratio
* **E. ICMP anomalies** — request bursts and host-discovery sweeps
* **F. DNS anomalies** — query rate, long names, unique sub-domains, NXDOMAIN

Design notes
------------
* Sliding windows use the **event timestamp**, so results are reproducible
  and replayed/batched events are evaluated correctly.
* All per-key state lives in bounded LRU maps, so spoofed-source floods
  cannot exhaust memory.
* After a rule fires for a key it is held back for one window; the
  processor then aggregates repeated findings into the same alert.

The original public class :class:`ThreatDetector` (``analyze(event_dict)``) is
kept at the bottom of this module for backward compatibility.
"""

from __future__ import annotations

import logging
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from typing import Callable

from .events import NetworkEvent
from .netutils import IpClassifier, parent_domain, truncate
from .rules import (
    AUTH_SERVICE_PORTS,
    COMMON_OUTBOUND_PORTS,
    RULES_BY_ID,
    RuleConfig,
    default_rule_configs,
)

logger = logging.getLogger("netsentinel.detector")


# ── bounded data structures ─────────────────────────────────────────────────
class LRU(OrderedDict):
    """Ordered dict that evicts the least recently used key beyond ``maxsize``."""

    def __init__(self, maxsize: int = 20_000):
        super().__init__()
        self.maxsize = maxsize

    def get_or_create(self, key, factory: Callable):
        try:
            value = self[key]
            self.move_to_end(key)
            return value
        except KeyError:
            value = factory()
            self[key] = value
            if len(self) > self.maxsize:
                self.popitem(last=False)
            return value

    def put(self, key, value) -> None:
        self[key] = value
        self.move_to_end(key)
        if len(self) > self.maxsize:
            self.popitem(last=False)


class CountWindow:
    """Timestamps of occurrences inside a sliding window."""

    __slots__ = ("times",)

    def __init__(self):
        self.times: deque[float] = deque(maxlen=200_000)

    def add(self, ts: float) -> None:
        self.times.append(ts)

    def prune(self, now: float, window: float) -> None:
        limit = now - window
        times = self.times
        while times and times[0] < limit:
            times.popleft()

    def count(self) -> int:
        return len(self.times)

    def first(self) -> float | None:
        return self.times[0] if self.times else None


class DistinctWindow:
    """Items inside a sliding window with O(1) distinct counting."""

    __slots__ = ("items", "counts")
    MAX_ITEMS = 200_000

    def __init__(self):
        self.items: deque[tuple[float, object]] = deque()
        self.counts: Counter = Counter()

    def add(self, ts: float, item) -> None:
        self.items.append((ts, item))
        self.counts[item] += 1
        if len(self.items) > self.MAX_ITEMS:
            self._pop()

    def _pop(self) -> None:
        _, item = self.items.popleft()
        remaining = self.counts[item] - 1
        if remaining <= 0:
            del self.counts[item]
        else:
            self.counts[item] = remaining

    def prune(self, now: float, window: float) -> None:
        limit = now - window
        while self.items and self.items[0][0] < limit:
            self._pop()

    def distinct(self) -> int:
        return len(self.counts)

    def total(self) -> int:
        return len(self.items)

    def first(self) -> float | None:
        return self.items[0][0] if self.items else None

    def values(self) -> list:
        return list(self.counts)


class SumWindow:
    """Running sum inside a sliding window, with a per-key breakdown."""

    __slots__ = ("items", "total", "by_key")

    def __init__(self):
        self.items: deque[tuple[float, int, object]] = deque()
        self.total = 0
        self.by_key: Counter = Counter()

    def add(self, ts: float, amount: int, key=None) -> None:
        self.items.append((ts, amount, key))
        self.total += amount
        self.by_key[key] += amount

    def prune(self, now: float, window: float) -> None:
        limit = now - window
        while self.items and self.items[0][0] < limit:
            _, amount, key = self.items.popleft()
            self.total -= amount
            remaining = self.by_key[key] - amount
            if remaining <= 0:
                del self.by_key[key]
            else:
                self.by_key[key] = remaining

    def first(self) -> float | None:
        return self.items[0][0] if self.items else None


# ── findings ────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    """Raw detection result produced by a module (scored by the processor)."""

    rule_id: str
    src_ip: str | None
    dst_ip: str | None
    observed: float
    threshold: float
    window_seconds: float | None
    description: str
    evidence: dict
    evidence_summary: list[str]
    first_seen: float
    last_seen: float
    port: int | None = None
    service: str | None = None
    context: dict = field(default_factory=dict)

    @property
    def threat_type(self) -> str:
        return RULES_BY_ID[self.rule_id].threat_type

    @property
    def dedup_key(self) -> str:
        scope = self.context.get("dedup_scope") or self.port or ""
        return f"{self.rule_id}|{self.src_ip or '*'}|{self.dst_ip or '*'}|{scope}"


# ── module base class ───────────────────────────────────────────────────────
class DetectionModule:
    module_id = "?"
    name = ""
    rule_ids: tuple[str, ...] = ()

    def __init__(self, engine: "DetectionEngine"):
        self.engine = engine
        self.reset()

    def reset(self) -> None:
        self._fired = LRU(50_000)

    def cfg(self, rule_id: str) -> RuleConfig | None:
        config = self.engine.rules.get(rule_id)
        return config if config is not None and config.enabled else None

    def can_fire(self, rule_id: str, key, now: float, hold: float) -> bool:
        state = self._fired.get((rule_id, key))
        return state is None or now - state[0] >= hold

    def should_report(self, rule_id: str, key, now: float, hold: float, observed: float) -> bool:
        """Report when the hold period is over, or earlier if the pattern doubled in intensity
        (lets an alert escalate while an attack intensifies)."""
        state = self._fired.get((rule_id, key))
        if state is None or now - state[0] >= hold:
            return True
        return observed >= 2 * state[1] > 0

    def mark(self, rule_id: str, key, now: float, observed: float = 0.0) -> None:
        self._fired.put((rule_id, key), (now, observed))

    def process(self, ev: NetworkEvent) -> list[Finding]:  # pragma: no cover - abstract
        return []


def _fmt_ports(ports: list[int], limit: int = 20) -> str:
    shown = ", ".join(str(p) for p in ports[:limit])
    return shown + (" …" if len(ports) > limit else "")


# ── Module A: port scanning ─────────────────────────────────────────────────
class PortScanModule(DetectionModule):
    module_id = "A"
    name = "Port scanning"
    rule_ids = ("port_scan.distinct_ports", "port_scan.host_sweep")

    def reset(self) -> None:
        super().reset()
        self.ports = LRU()   # (src, dst) → DistinctWindow[dst_port]
        self.hosts = LRU()   # (src, dst_port) → DistinctWindow[dst_ip]

    @staticmethod
    def is_probe(ev: NetworkEvent) -> bool:
        if not ev.src_ip or not ev.dst_ip or ev.dst_port is None:
            return False
        if ev.protocol == "TCP":
            return ev.is_syn
        if ev.protocol == "UDP":
            return ev.dst_port < 1024
        return False

    def process(self, ev: NetworkEvent) -> list[Finding]:
        if not self.is_probe(ev):
            return []
        out: list[Finding] = []
        now = ev.ts

        cfg = self.cfg("port_scan.distinct_ports")
        if cfg:
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            key = (ev.src_ip, ev.dst_ip)
            win = self.ports.get_or_create(key, DistinctWindow)
            win.add(now, ev.dst_port)
            win.prune(now, window)
            distinct = win.distinct()
            if distinct >= threshold and self.should_report(cfg.rule_id, key, now, window, distinct):
                self.mark(cfg.rule_id, key, now, distinct)
                ports = sorted(win.values())
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        observed=distinct,
                        threshold=threshold,
                        window_seconds=window,
                        description=(
                            f"{ev.src_ip} attempted connections to {distinct} distinct ports on "
                            f"{ev.dst_ip} within {window:g} s."
                        ),
                        evidence={
                            "distinct_ports": distinct,
                            "connection_attempts": win.total(),
                            "ports": ports[:64],
                            "protocol": ev.protocol,
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{distinct} distinct destination ports probed in {window:g} s (threshold {threshold:g})",
                            f"{win.total()} connection attempts (TCP SYN without completed handshake or UDP probes)",
                            f"Ports probed: {_fmt_ports(ports)}",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )

        cfg = self.cfg("port_scan.host_sweep")
        if cfg and self.engine.classifier.is_internal(ev.dst_ip):
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            key = (ev.src_ip, ev.dst_port)
            win = self.hosts.get_or_create(key, DistinctWindow)
            win.add(now, ev.dst_ip)
            win.prune(now, window)
            distinct = win.distinct()
            if distinct >= threshold and self.should_report(cfg.rule_id, key, now, window, distinct):
                self.mark(cfg.rule_id, key, now, distinct)
                hosts = sorted(win.values())
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=None,
                        observed=distinct,
                        threshold=threshold,
                        window_seconds=window,
                        port=ev.dst_port,
                        description=(
                            f"{ev.src_ip} probed port {ev.dst_port} on {distinct} distinct internal hosts "
                            f"within {window:g} s."
                        ),
                        evidence={
                            "distinct_hosts": distinct,
                            "port": ev.dst_port,
                            "hosts": hosts[:50],
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"Port {ev.dst_port} probed on {distinct} hosts in {window:g} s (threshold {threshold:g})",
                            f"Hosts: {', '.join(hosts[:10])}{' …' if len(hosts) > 10 else ''}",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )
        return out


# ── Module B: brute-force patterns ──────────────────────────────────────────
class BruteForceModule(DetectionModule):
    module_id = "B"
    name = "Brute-force patterns"
    rule_ids = ("brute_force.auth_failures", "brute_force.repeated_connections")

    def reset(self) -> None:
        super().reset()
        self.failures = LRU()     # (src, dst, port) → deque[(ts, info)]
        self.connections = LRU()  # (src, dst, port) → CountWindow

    def process(self, ev: NetworkEvent) -> list[Finding]:
        out: list[Finding] = []
        now = ev.ts
        if ev.kind == "auth_failure" and ev.src_ip:
            cfg = self.cfg("brute_force.auth_failures")
            if cfg:
                window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
                key = (ev.src_ip, ev.dst_ip, ev.dst_port)
                samples = self.failures.get_or_create(key, lambda: deque(maxlen=10_000))
                samples.append((now, ev.info))
                while samples and samples[0][0] < now - window:
                    samples.popleft()
                count = len(samples)
                if count >= threshold and self.should_report(cfg.rule_id, key, now, window, count):
                    self.mark(cfg.rule_id, key, now, count)
                    service = ev.service or AUTH_SERVICE_PORTS.get(ev.dst_port or -1, "authentication service")
                    source_label = (
                        "Simulated SSH authentication log" if ev.mode == "SIMULATION" else "Authentication event source"
                    )
                    out.append(
                        Finding(
                            rule_id=cfg.rule_id,
                            src_ip=ev.src_ip,
                            dst_ip=ev.dst_ip,
                            observed=count,
                            threshold=threshold,
                            window_seconds=window,
                            port=ev.dst_port,
                            service=service,
                            description=(
                                f"{ev.src_ip} produced {count} failed {service} authentication attempts "
                                f"against {ev.dst_ip} within {window:g} s."
                            ),
                            evidence={
                                "failed_attempts": count,
                                "service": service,
                                "port": ev.dst_port,
                                "event_source": source_label,
                                "samples": [info for _, info in list(samples)[-5:]],
                                "threshold": threshold,
                                "window_seconds": window,
                            },
                            evidence_summary=[
                                f"{count} authentication failures in {window:g} s (threshold {threshold:g})",
                                f"Service: {service} (port {ev.dst_port})",
                                f"Evidence source: {source_label}",
                            ],
                            first_seen=samples[0][0] if samples else now,
                            last_seen=now,
                        )
                    )
        elif ev.protocol == "TCP" and ev.is_syn and ev.dst_port in AUTH_SERVICE_PORTS and ev.src_ip:
            cfg = self.cfg("brute_force.repeated_connections")
            if cfg:
                window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
                key = (ev.src_ip, ev.dst_ip, ev.dst_port)
                win = self.connections.get_or_create(key, CountWindow)
                win.add(now)
                win.prune(now, window)
                count = win.count()
                if count >= threshold and self.should_report(cfg.rule_id, key, now, window, count):
                    self.mark(cfg.rule_id, key, now, count)
                    service = AUTH_SERVICE_PORTS[ev.dst_port]
                    out.append(
                        Finding(
                            rule_id=cfg.rule_id,
                            src_ip=ev.src_ip,
                            dst_ip=ev.dst_ip,
                            observed=count,
                            threshold=threshold,
                            window_seconds=window,
                            port=ev.dst_port,
                            service=service,
                            description=(
                                f"{ev.src_ip} opened {count} new connections to {service} (port {ev.dst_port}) "
                                f"on {ev.dst_ip} within {window:g} s."
                            ),
                            evidence={
                                "connection_attempts": count,
                                "service": service,
                                "port": ev.dst_port,
                                "threshold": threshold,
                                "window_seconds": window,
                                "note": "Credentials are encrypted and were not inspected; this is a connection-pattern indicator.",
                            },
                            evidence_summary=[
                                f"{count} new TCP connections to {service} in {window:g} s (threshold {threshold:g})",
                                "Login success/failure cannot be observed from encrypted traffic",
                            ],
                            first_seen=win.first() or now,
                            last_seen=now,
                        )
                    )
        return out


# ── Module C: suspicious outbound / exfiltration indicators ────────────────
class OutboundModule(DetectionModule):
    module_id = "C"
    name = "Suspicious outbound traffic"
    rule_ids = (
        "exfil.outbound_volume",
        "exfil.large_transfer",
        "exfil.destination_fanout",
        "exfil.repeated_unusual_destination",
    )
    FLOW_IDLE_SECONDS = 120.0

    def reset(self) -> None:
        super().reset()
        self.volume = LRU()          # src → SumWindow (bytes by destination)
        self.flows = LRU(50_000)     # flow 5-tuple → [bytes, first_ts, last_ts, fired]
        self.fanout = LRU()          # src → DistinctWindow[dst]
        self.unusual = LRU()         # (src, dst, port) → CountWindow

    def process(self, ev: NetworkEvent) -> list[Finding]:
        if not ev.src_ip or not ev.dst_ip:
            return []
        if self.engine.classifier.direction(ev.src_ip, ev.dst_ip) != "outbound":
            return []
        out: list[Finding] = []
        now = ev.ts
        nbytes = ev.byte_count

        cfg = self.cfg("exfil.outbound_volume")
        if cfg and nbytes > 0:
            window = float(cfg.param("window_seconds"))
            threshold_mb = float(cfg.param("threshold_mb"))
            win = self.volume.get_or_create(ev.src_ip, SumWindow)
            win.add(now, nbytes, ev.dst_ip)
            win.prune(now, window)
            if win.total >= threshold_mb * 1_000_000 and self.should_report(cfg.rule_id, ev.src_ip, now, window, win.total):
                self.mark(cfg.rule_id, ev.src_ip, now, win.total)
                top = win.by_key.most_common(5)
                megabytes = round(win.total / 1_000_000, 2)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=top[0][0] if len(top) == 1 else None,
                        observed=megabytes,
                        threshold=threshold_mb,
                        window_seconds=window,
                        description=(
                            f"{ev.src_ip} sent {megabytes:g} MB to external destinations within {window:g} s."
                        ),
                        evidence={
                            "outbound_bytes": win.total,
                            "outbound_megabytes": megabytes,
                            "destinations": [{"ip": ip, "bytes": b} for ip, b in top],
                            "threshold_mb": threshold_mb,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{megabytes:g} MB outbound in {window:g} s (threshold {threshold_mb:g} MB)",
                            "Top destinations: " + ", ".join(f"{ip} ({b / 1e6:.1f} MB)" for ip, b in top),
                            "Indicator only — large uploads such as backups can be legitimate",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )

        cfg = self.cfg("exfil.large_transfer")
        if cfg:
            threshold_mb = float(cfg.param("threshold_mb"))
            threshold = threshold_mb * 1_000_000
            if ev.kind == "transfer":
                key = (ev.src_ip, ev.dst_ip)
                if nbytes >= threshold and self.can_fire(cfg.rule_id, key, now, 60.0):
                    self.mark(cfg.rule_id, key, now, nbytes)
                    out.append(self._large_transfer_finding(cfg, ev, nbytes, now, now, threshold_mb))
            elif ev.protocol in ("TCP", "UDP") and ev.src_port is not None:
                flow_key = (ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port, ev.protocol)
                state = self.flows.get(flow_key)
                if state is None or now - state[2] > self.FLOW_IDLE_SECONDS:
                    state = [0, now, now, False]
                    self.flows.put(flow_key, state)
                state[0] += nbytes
                state[2] = now
                if not state[3] and state[0] >= threshold:
                    state[3] = True
                    out.append(self._large_transfer_finding(cfg, ev, state[0], state[1], now, threshold_mb))

        cfg = self.cfg("exfil.destination_fanout")
        if cfg and ((ev.protocol == "TCP" and ev.is_syn) or ev.protocol == "UDP"):
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            win = self.fanout.get_or_create(ev.src_ip, DistinctWindow)
            win.add(now, ev.dst_ip)
            win.prune(now, window)
            distinct = win.distinct()
            if distinct >= threshold and self.should_report(cfg.rule_id, ev.src_ip, now, window, distinct):
                self.mark(cfg.rule_id, ev.src_ip, now, distinct)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=None,
                        observed=distinct,
                        threshold=threshold,
                        window_seconds=window,
                        description=f"{ev.src_ip} contacted {distinct} distinct external hosts within {window:g} s.",
                        evidence={
                            "distinct_destinations": distinct,
                            "sample_destinations": sorted(win.values())[:20],
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{distinct} distinct external destinations in {window:g} s (threshold {threshold:g})",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )

        cfg = self.cfg("exfil.repeated_unusual_destination")
        if (
            cfg
            and ev.protocol == "TCP"
            and ev.is_syn
            and ev.dst_port is not None
            and ev.dst_port not in COMMON_OUTBOUND_PORTS
        ):
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            key = (ev.src_ip, ev.dst_ip, ev.dst_port)
            win = self.unusual.get_or_create(key, CountWindow)
            win.add(now)
            win.prune(now, window)
            count = win.count()
            if count >= threshold and self.should_report(cfg.rule_id, key, now, window, count):
                self.mark(cfg.rule_id, key, now, count)
                first = win.first() or now
                interval = (now - first) / max(1, count - 1)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        observed=count,
                        threshold=threshold,
                        window_seconds=window,
                        port=ev.dst_port,
                        description=(
                            f"{ev.src_ip} opened {count} connections to {ev.dst_ip}:{ev.dst_port} "
                            f"(uncommon port) within {window:g} s."
                        ),
                        evidence={
                            "connections": count,
                            "destination": ev.dst_ip,
                            "port": ev.dst_port,
                            "average_interval_seconds": round(interval, 2),
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{count} connections to {ev.dst_ip}:{ev.dst_port} in {window:g} s (threshold {threshold:g})",
                            f"Average interval {interval:.2f} s between connections (beacon-like regularity)",
                            f"Port {ev.dst_port} is not in the list of common outbound service ports",
                        ],
                        first_seen=first,
                        last_seen=now,
                    )
                )
        return out

    def _large_transfer_finding(self, cfg, ev, total_bytes, first, last, threshold_mb) -> Finding:
        megabytes = round(total_bytes / 1_000_000, 2)
        flow = (
            f"{ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port}"
            if ev.src_port is not None
            else f"{ev.src_ip} → {ev.dst_ip}"
        )
        return Finding(
            rule_id=cfg.rule_id,
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            observed=megabytes,
            threshold=threshold_mb,
            window_seconds=None,
            port=ev.dst_port,
            description=f"A single outbound transfer of {megabytes:g} MB from {ev.src_ip} to {ev.dst_ip} was observed.",
            evidence={
                "transfer_bytes": int(total_bytes),
                "transfer_megabytes": megabytes,
                "flow": flow,
                "protocol": ev.protocol,
                "duration_seconds": round(last - first, 2),
                "threshold_mb": threshold_mb,
            },
            evidence_summary=[
                f"{megabytes:g} MB in one transfer/flow (threshold {threshold_mb:g} MB)",
                f"Flow: {flow} over {last - first:.1f} s",
                "Indicator only — not confirmed data theft",
            ],
            first_seen=first,
            last_seen=last,
        )


# ── Module D: SYN flood indicators ──────────────────────────────────────────
class SynFloodModule(DetectionModule):
    module_id = "D"
    name = "SYN flood indicators"
    rule_ids = ("syn_flood.syn_rate",)

    def reset(self) -> None:
        super().reset()
        self.syns = LRU(5_000)          # dst → CountWindow
        self.sources = LRU(5_000)       # dst → DistinctWindow[src]
        self.completed = LRU(5_000)     # dst → CountWindow (final ACK observed)
        self.ports = LRU(5_000)         # dst → Counter[dst_port]
        self.pending = LRU(100_000)     # (src, sport, dst, dport) → SYN timestamp

    def process(self, ev: NetworkEvent) -> list[Finding]:
        if ev.protocol != "TCP" or not ev.tcp_flags or not ev.src_ip or not ev.dst_ip:
            return []
        cfg = self.cfg("syn_flood.syn_rate")
        if not cfg:
            return []
        now = ev.ts
        window = float(cfg.param("window_seconds"))
        if ev.is_ack_only:
            started = self.pending.pop((ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port), None)
            if started is not None:
                self.completed.get_or_create(ev.dst_ip, CountWindow).add(now)
            return []
        if not ev.is_syn:
            return []

        dst = ev.dst_ip
        syns = self.syns.get_or_create(dst, CountWindow)
        syns.add(now)
        syns.prune(now, window)
        sources = self.sources.get_or_create(dst, DistinctWindow)
        sources.add(now, ev.src_ip)
        sources.prune(now, window)
        ports = self.ports.get_or_create(dst, Counter)
        ports[ev.dst_port] += 1
        self.pending.put((ev.src_ip, ev.src_port, dst, ev.dst_port), now)

        count = syns.count()
        threshold = cfg.param("threshold")
        if count < threshold or not self.should_report(cfg.rule_id, dst, now, window, count):
            return []
        completed = self.completed.get_or_create(dst, CountWindow)
        completed.prune(now, window)
        incomplete_ratio = 1.0 - min(1.0, completed.count() / count)
        min_ratio = float(cfg.param("min_incomplete_ratio"))
        if incomplete_ratio < min_ratio:
            return []
        self.mark(cfg.rule_id, dst, now, count)
        distinct_sources = sources.distinct()
        top_sources = sources.counts.most_common(5)
        external = sum(1 for ip in sources.values() if self.engine.classifier.is_external(ip))
        top_ports = [p for p, _ in ports.most_common(5)]
        return [
            Finding(
                rule_id=cfg.rule_id,
                src_ip=top_sources[0][0] if distinct_sources == 1 else None,
                dst_ip=dst,
                observed=count,
                threshold=threshold,
                window_seconds=window,
                port=top_ports[0] if top_ports else None,
                description=(
                    f"{count} TCP SYN packets from {distinct_sources} source(s) reached {dst} within "
                    f"{window:g} s; {incomplete_ratio:.0%} of handshakes were not completed."
                ),
                evidence={
                    "syn_packets": count,
                    "distinct_sources": distinct_sources,
                    "completed_handshakes": completed.count(),
                    "incomplete_ratio": round(incomplete_ratio, 3),
                    "target_ports": top_ports,
                    "top_sources": [{"ip": ip, "syn_packets": n} for ip, n in top_sources],
                    "threshold": threshold,
                    "window_seconds": window,
                },
                evidence_summary=[
                    f"{count} SYN packets in {window:g} s (threshold {threshold:g})",
                    f"{incomplete_ratio:.0%} incomplete handshakes (minimum {min_ratio:.0%})",
                    f"{distinct_sources} distinct source address(es) — spoofed sources are common in floods",
                ],
                first_seen=syns.first() or now,
                last_seen=now,
                context={"source_external": external > distinct_sources / 2},
            )
        ]


# ── Module E: ICMP anomalies ────────────────────────────────────────────────
ICMP_REQUEST_TYPES = {8, 13, 15, 17, 128}


class IcmpModule(DetectionModule):
    module_id = "E"
    name = "ICMP anomalies"
    rule_ids = ("icmp.rate", "icmp.sweep")

    def reset(self) -> None:
        super().reset()
        self.rate = LRU()    # src → CountWindow
        self.sweep = LRU()   # src → DistinctWindow[dst]

    def process(self, ev: NetworkEvent) -> list[Finding]:
        # Only ICMP *requests* are attributed to their sender, so a victim's
        # echo replies never make the victim look like the attacker.
        if ev.protocol != "ICMP" or not ev.src_ip or ev.icmp_type not in ICMP_REQUEST_TYPES:
            return []
        out: list[Finding] = []
        now = ev.ts

        cfg = self.cfg("icmp.rate")
        if cfg:
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            win = self.rate.get_or_create(ev.src_ip, CountWindow)
            win.add(now)
            win.prune(now, window)
            count = win.count()
            if count >= threshold and self.should_report(cfg.rule_id, ev.src_ip, now, window, count):
                self.mark(cfg.rule_id, ev.src_ip, now, count)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        observed=count,
                        threshold=threshold,
                        window_seconds=window,
                        description=f"{ev.src_ip} sent {count} ICMP requests within {window:g} s.",
                        evidence={
                            "icmp_requests": count,
                            "rate_per_second": round(count / window, 1),
                            "last_target": ev.dst_ip,
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{count} ICMP requests in {window:g} s (threshold {threshold:g})",
                            f"≈{count / window:.1f} packets per second",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )

        cfg = self.cfg("icmp.sweep")
        if cfg and ev.icmp_type in (8, 128) and ev.dst_ip:
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            win = self.sweep.get_or_create(ev.src_ip, DistinctWindow)
            win.add(now, ev.dst_ip)
            win.prune(now, window)
            distinct = win.distinct()
            if distinct >= threshold and self.should_report(cfg.rule_id, ev.src_ip, now, window, distinct):
                self.mark(cfg.rule_id, ev.src_ip, now, distinct)
                hosts = sorted(win.values())
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=ev.src_ip,
                        dst_ip=None,
                        observed=distinct,
                        threshold=threshold,
                        window_seconds=window,
                        description=f"{ev.src_ip} sent ICMP echo requests to {distinct} distinct hosts within {window:g} s.",
                        evidence={
                            "distinct_hosts": distinct,
                            "hosts": hosts[:50],
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"Echo requests to {distinct} hosts in {window:g} s (threshold {threshold:g})",
                            f"Hosts: {', '.join(hosts[:10])}{' …' if len(hosts) > 10 else ''}",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )
        return out


# ── Module F: DNS anomalies ─────────────────────────────────────────────────
class DnsModule(DetectionModule):
    module_id = "F"
    name = "DNS anomalies"
    rule_ids = ("dns.query_rate", "dns.long_query", "dns.unique_subdomains", "dns.nxdomain_rate")
    LONG_QUERY_HOLD_SECONDS = 30.0

    def reset(self) -> None:
        super().reset()
        self.rate = LRU()        # src → CountWindow
        self.subdomains = LRU()  # (src, parent) → DistinctWindow[qname]
        self.nxdomain = LRU()    # client → deque[(ts, qname)]

    def process(self, ev: NetworkEvent) -> list[Finding]:
        if ev.protocol != "DNS" or not ev.dns_query:
            return []
        now = ev.ts
        out: list[Finding] = []
        qname = ev.dns_query.rstrip(".")
        parent = parent_domain(qname)

        if ev.dns_is_response:
            cfg = self.cfg("dns.nxdomain_rate")
            if cfg and ev.dns_rcode == 3 and ev.dst_ip:
                window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
                client = ev.dst_ip
                samples = self.nxdomain.get_or_create(client, lambda: deque(maxlen=10_000))
                samples.append((now, qname))
                while samples and samples[0][0] < now - window:
                    samples.popleft()
                count = len(samples)
                if count >= threshold and self.should_report(cfg.rule_id, client, now, window, count):
                    self.mark(cfg.rule_id, client, now, count)
                    names = [truncate(name, 60) for _, name in list(samples)[-5:]]
                    out.append(
                        Finding(
                            rule_id=cfg.rule_id,
                            src_ip=client,
                            dst_ip=ev.src_ip,
                            observed=count,
                            threshold=threshold,
                            window_seconds=window,
                            description=f"{client} received {count} NXDOMAIN responses within {window:g} s.",
                            evidence={
                                "nxdomain_responses": count,
                                "resolver": ev.src_ip,
                                "sample_names": names,
                                "threshold": threshold,
                                "window_seconds": window,
                            },
                            evidence_summary=[
                                f"{count} failed lookups (NXDOMAIN) in {window:g} s (threshold {threshold:g})",
                                "Sample names: " + ", ".join(names),
                                "Consistent with domain-generation algorithms or misconfiguration — not proof",
                            ],
                            first_seen=samples[0][0] if samples else now,
                            last_seen=now,
                        )
                    )
            return out

        src = ev.src_ip
        if not src:
            return out

        cfg = self.cfg("dns.query_rate")
        if cfg:
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            win = self.rate.get_or_create(src, CountWindow)
            win.add(now)
            win.prune(now, window)
            count = win.count()
            if count >= threshold and self.should_report(cfg.rule_id, src, now, window, count):
                self.mark(cfg.rule_id, src, now, count)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=src,
                        dst_ip=ev.dst_ip,
                        observed=count,
                        threshold=threshold,
                        window_seconds=window,
                        description=f"{src} sent {count} DNS queries within {window:g} s.",
                        evidence={
                            "dns_queries": count,
                            "resolver": ev.dst_ip,
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[f"{count} DNS queries in {window:g} s (threshold {threshold:g})"],
                        first_seen=win.first() or now,
                        last_seen=now,
                    )
                )

        cfg = self.cfg("dns.long_query")
        if cfg:
            max_length = int(cfg.param("max_length"))
            max_label = int(cfg.param("max_label_length"))
            longest = max((len(label) for label in qname.split(".")), default=0)
            too_long = len(qname) >= max_length
            if (too_long or longest >= max_label) and self.can_fire(
                cfg.rule_id, (src, parent), now, self.LONG_QUERY_HOLD_SECONDS
            ):
                self.mark(cfg.rule_id, (src, parent), now, len(qname))
                observed, threshold = (len(qname), max_length) if too_long else (longest, max_label)
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=src,
                        dst_ip=ev.dst_ip,
                        observed=observed,
                        threshold=threshold,
                        window_seconds=None,
                        description=(
                            f"{src} queried a {len(qname)}-character name under {parent} "
                            f"(longest label {longest} characters)."
                        ),
                        evidence={
                            "query_length": len(qname),
                            "longest_label": longest,
                            "parent_domain": parent,
                            "sample_query": truncate(qname, 90),
                            "max_length": max_length,
                            "max_label_length": max_label,
                        },
                        evidence_summary=[
                            f"Query name length {len(qname)} (limit {max_length}), longest label {longest} (limit {max_label})",
                            f"Parent domain: {parent}",
                            "Long random-looking names can indicate DNS tunnelling — verification required",
                        ],
                        first_seen=now,
                        last_seen=now,
                        context={"dedup_scope": parent},
                    )
                )

        cfg = self.cfg("dns.unique_subdomains")
        if cfg and qname.lower() != parent:
            window, threshold = float(cfg.param("window_seconds")), cfg.param("threshold")
            key = (src, parent)
            win = self.subdomains.get_or_create(key, DistinctWindow)
            win.add(now, qname.lower())
            win.prune(now, window)
            distinct = win.distinct()
            if distinct >= threshold and self.should_report(cfg.rule_id, key, now, window, distinct):
                self.mark(cfg.rule_id, key, now, distinct)
                samples = [truncate(name, 60) for name in win.values()[:5]]
                out.append(
                    Finding(
                        rule_id=cfg.rule_id,
                        src_ip=src,
                        dst_ip=ev.dst_ip,
                        observed=distinct,
                        threshold=threshold,
                        window_seconds=window,
                        description=(
                            f"{src} queried {distinct} distinct sub-domains of {parent} within {window:g} s."
                        ),
                        evidence={
                            "parent_domain": parent,
                            "distinct_subdomains": distinct,
                            "sample_queries": samples,
                            "threshold": threshold,
                            "window_seconds": window,
                        },
                        evidence_summary=[
                            f"{distinct} unique sub-domains of {parent} in {window:g} s (threshold {threshold:g})",
                            "Pattern consistent with DNS tunnelling or data encoding — not proof of malicious activity",
                        ],
                        first_seen=win.first() or now,
                        last_seen=now,
                        context={"dedup_scope": parent},
                    )
                )
        return out


# ── engine ──────────────────────────────────────────────────────────────────
class DetectionEngine:
    """Runs every detection module over each event."""

    def __init__(self, rules: dict[str, RuleConfig] | None = None, classifier: IpClassifier | None = None):
        self.rules: dict[str, RuleConfig] = rules or default_rule_configs()
        self.classifier = classifier or IpClassifier()
        self.modules: list[DetectionModule] = [
            PortScanModule(self),
            BruteForceModule(self),
            OutboundModule(self),
            SynFloodModule(self),
            IcmpModule(self),
            DnsModule(self),
        ]
        self.hits: Counter = Counter()

    def update_rules(self, rules: dict[str, RuleConfig]) -> None:
        self.rules = rules

    def reset(self) -> None:
        for module in self.modules:
            module.reset()
        self.hits.clear()

    def process(self, ev: NetworkEvent) -> list[Finding]:
        findings: list[Finding] = []
        for module in self.modules:
            try:
                result = module.process(ev)
            except Exception:  # pragma: no cover - defensive: one bad event must not stop detection
                logger.exception("Detection module %s failed on event %s", module.module_id, ev)
                continue
            if result:
                findings.extend(result)
        for finding in findings:
            self.hits[finding.rule_id] += 1
        return findings


# ── backward compatibility with the original NetSentinel API ────────────────
_LEGACY_TYPES = {"PORT_SCAN": "port_scan", "BRUTE_FORCE": "brute_force", "SUSPICIOUS_OUTBOUND": "data_exfil"}


class ThreatDetector:
    """The original ``ThreatDetector.analyze(event_dict)`` interface.

    Internally the upgraded :class:`DetectionEngine` (with the simulated LAN
    ``192.168.1.0/24`` as the internal network) analyses the legacy event.
    Returns the original dict format or ``None``.
    """

    # Original thresholds (kept as the engine defaults):
    PORT_SCAN_THRESHOLD = 10
    PORT_SCAN_WINDOW = 5.0
    BRUTE_FORCE_THRESHOLD = 5
    BRUTE_FORCE_WINDOW = 10.0
    EXFIL_SIZE_THRESHOLD = 50000  # KB (~50 MB)

    def __init__(self):
        from .simulator import SIM_INTERNAL_NETWORKS

        self.engine = DetectionEngine(classifier=IpClassifier(SIM_INTERNAL_NETWORKS))

    def analyze(self, event: dict) -> dict | None:
        from .simulator import legacy_event_to_network_events

        for ev in legacy_event_to_network_events(event, mode="SIMULATION", ts=time.time()):
            for finding in self.engine.process(ev):
                severity = "medium" if finding.threat_type == "SUSPICIOUS_OUTBOUND" else "critical"
                return {
                    "threat_type": _LEGACY_TYPES.get(finding.threat_type, finding.threat_type.lower()),
                    "severity": severity,
                    "source_node": event.get("source_node", ""),
                    "target_node": event.get("target_node", ""),
                    "message": finding.description,
                    "details": "; ".join(finding.evidence_summary),
                }
        return None
