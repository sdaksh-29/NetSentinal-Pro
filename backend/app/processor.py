"""
NetSentinel Pro — event processing pipeline.

``EventProcessor`` consumes :class:`NetworkEvent` objects from every source
(live capture, Simulation Lab, legacy ``/inject``) and hands each one to the
:class:`ModePipeline` of its mode.  A pipeline:

1. updates real-time statistics (``TrafficStats``),
2. updates the device/link model (``TopologyTracker``),
3. runs the detection engine (``DetectionEngine``),
4. stores notable events and alerts in SQLite (batched, in a worker thread),
5. publishes alerts / stats / topology to the dashboard via WebSockets.

All database writes of a pipeline happen sequentially inside the processor
loop, so the in-memory state never races with persistence.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy import insert, select, update

from .detector import DetectionEngine, Finding
from .events import NetworkEvent
from .models import Device, MonitoringSession, NetworkEventRecord, ThreatAlert, TrafficSnapshot
from .netutils import IpClassifier, dt_to_ts, ts_to_dt, utc_now
from .rules import RULES_BY_ID
from .scoring import SEVERITY_RANK, compute_risk
from .serializers import alert_to_dict
from .stats import TrafficStats
from .topology import DeviceState, TopologyTracker

if TYPE_CHECKING:  # pragma: no cover
    from .runtime import Runtime

logger = logging.getLogger("netsentinel.processor")

CRITICAL_ASSET_TYPES = {"server", "router", "gateway"}


@dataclass
class ActiveAlert:
    id: int
    key: str
    rule_id: str
    src: str | None
    dst: str | None
    severity: str
    status: str
    first_seen: float
    last_seen: float
    occurrences: int


class AlertIndex:
    """In-memory view of recent alerts (dedup/aggregation + node status)."""

    def __init__(self):
        self.alerts: dict[int, ActiveAlert] = {}
        self.by_key: dict[str, int] = {}

    def upsert(self, alert: ActiveAlert) -> None:
        self.alerts[alert.id] = alert
        self.by_key[alert.key] = alert.id

    def get_by_key(self, key: str) -> ActiveAlert | None:
        alert_id = self.by_key.get(key)
        return self.alerts.get(alert_id) if alert_id is not None else None

    def set_status(self, alert_id: int, status: str) -> None:
        alert = self.alerts.get(alert_id)
        if alert is not None:
            alert.status = status

    def clear(self) -> None:
        self.alerts.clear()
        self.by_key.clear()

    def summary(self, now: float, window_seconds: float) -> tuple[dict, dict]:
        """(ip → (max severity, active alert count), (src, dst) → max severity)."""
        by_ip: dict[str, list] = {}
        by_edge: dict[tuple[str, str], str] = {}
        for alert in self.alerts.values():
            if alert.status == "RESOLVED" or now - alert.last_seen > window_seconds:
                continue
            for ip in (alert.src, alert.dst):
                if not ip:
                    continue
                entry = by_ip.setdefault(ip, [alert.severity, 0])
                entry[1] += 1
                if SEVERITY_RANK[alert.severity] > SEVERITY_RANK[entry[0]]:
                    entry[0] = alert.severity
            if alert.src and alert.dst:
                key = (alert.src, alert.dst)
                current = by_edge.get(key)
                if current is None or SEVERITY_RANK[alert.severity] > SEVERITY_RANK[current]:
                    by_edge[key] = alert.severity
        return {ip: (v[0], v[1]) for ip, v in by_ip.items()}, by_edge


class ModePipeline:
    """Statistics + topology + detection + persistence for one mode."""

    SNAPSHOT_SECONDS = 10.0
    DEVICE_FLUSH_SECONDS = 5.0

    def __init__(self, mode: str, runtime: "Runtime"):
        self.mode = mode
        self.runtime = runtime
        self.classifier = IpClassifier(runtime.internal_networks_for(mode))
        self.stats = TrafficStats(mode)
        self.topology = TopologyTracker(mode, self.classifier)
        self.engine = DetectionEngine(runtime.settings_service.rule_configs(), self.classifier)
        self.alerts = AlertIndex()
        self.session_id: int | None = None
        self.active = False
        self.packet_buffer: deque[dict] = deque(maxlen=25)
        self.recent_packets: deque[dict] = deque(maxlen=50)
        self.pending_events: list[NetworkEvent] = []
        self.pending_findings: list[Finding] = []
        self.new_devices: list[DeviceState] = []
        self._counter = 0
        self._tokens = 0.0
        self._token_ts = time.monotonic()
        self._last_snapshot = time.monotonic()
        self._last_device_flush = time.monotonic()

    # ── session lifecycle ──────────────────────────────────────────────
    def start_session(self, session_id: int) -> None:
        self.session_id = session_id
        self.stats.reset(session_id)
        self.stats.active = True
        self.topology.reset()
        self.engine.reset()
        self.packet_buffer.clear()
        self.recent_packets.clear()
        self.pending_events.clear()
        self.pending_findings.clear()
        self.new_devices.clear()
        self.active = True
        self._last_snapshot = time.monotonic()

    def stop_session(self) -> None:
        self.active = False
        self.stats.active = False

    def clear_state(self) -> None:
        """Forget everything in memory (used by data resets)."""
        self.stop_session()
        self.session_id = None
        self.stats.reset()
        self.topology.reset()
        self.engine.reset()
        self.alerts.clear()
        self.packet_buffer.clear()
        self.recent_packets.clear()

    # ── event handling (event-loop thread) ─────────────────────────────
    def _take_token(self) -> bool:
        limit = float(self.runtime.settings_service.get("capture").get("max_events_per_second", 200))
        now = time.monotonic()
        self._tokens = min(limit, self._tokens + (now - self._token_ts) * limit)
        self._token_ts = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False

    @staticmethod
    def is_notable(ev: NetworkEvent, new_flow: bool) -> bool:
        """Which events are stored as rows (all packets are counted in statistics)."""
        if ev.kind != "packet":
            return True
        if ev.protocol == "TCP":
            return ev.is_syn
        if ev.protocol == "DNS":
            return not ev.dns_is_response or ev.dns_rcode == 3
        if ev.protocol == "ICMP":
            return True
        if ev.protocol == "UDP":
            return new_flow
        return False

    def process_event(self, ev: NetworkEvent) -> None:
        direction = self.classifier.direction(ev.src_ip, ev.dst_ip)
        new_flow = self.stats.add(ev, direction)
        created = self.topology.observe(ev)
        if created:
            self.new_devices.extend(created)
        findings = self.engine.process(ev)
        if findings:
            self.pending_findings.extend(findings)
        if self.is_notable(ev, new_flow):
            if self._take_token():
                self.pending_events.append(ev)
                self.topology.count_stored_event(ev)
            else:
                self.stats.events_sampled_out += 1
        self._counter += 1
        summary = ev.summary(f"{self.mode[0]}-{self._counter}")
        self.packet_buffer.append(summary)
        self.recent_packets.append(summary)

    def has_findings(self) -> bool:
        return bool(self.pending_findings)

    def has_pending(self) -> bool:
        return bool(self.pending_events or self.pending_findings or self.new_devices)

    def alert_summary(self, now: float | None = None) -> tuple[dict, dict]:
        now = now if now is not None else time.time()
        window = float(self.runtime.settings_service.get("alerts").get("status_window_minutes", 60)) * 60
        return self.alerts.summary(now, window)

    def build_topology(self) -> dict:
        now = time.time()
        by_ip, by_edge = self.alert_summary(now)
        return self.topology.build(by_ip, by_edge, now)

    # ── persistence (runs in a worker thread, never concurrently) ──────
    def persist(self, periodic: bool = False) -> dict:
        events, self.pending_events = self.pending_events, []
        findings, self.pending_findings = self.pending_findings, []
        new_devices, self.new_devices = self.new_devices, []
        snapshot = self.stats.take_snapshot() if periodic else None
        result = {"created": [], "updated": [], "new_devices": []}
        if not (events or findings or new_devices or snapshot or periodic):
            return result
        now = time.time()
        by_ip, _ = self.alert_summary(now)
        with self.runtime.db.session() as db:
            self._flush_devices(db, by_ip, now, force=bool(new_devices or events or findings or periodic))
            if events:
                rows = []
                for ev in events:
                    src = self.topology.devices.get(ev.src_ip) if ev.src_ip else None
                    dst = self.topology.devices.get(ev.dst_ip) if ev.dst_ip else None
                    rows.append(ev.record(src.db_id if src else None, dst.db_id if dst else None))
                db.execute(insert(NetworkEventRecord), rows)
                self.stats.events_stored += len(rows)
            created, updated = self._apply_findings(db, findings, now) if findings else ([], [])
            if snapshot is not None:
                start, bucket = snapshot
                db.add(
                    TrafficSnapshot(
                        session_id=self.session_id,
                        mode=self.mode,
                        bucket_start=ts_to_dt(start),
                        bucket_seconds=int(self.SNAPSHOT_SECONDS),
                        packets=bucket.packets,
                        bytes=bucket.bytes,
                        tcp=bucket.tcp,
                        udp=bucket.udp,
                        icmp=bucket.icmp,
                        dns=bucket.dns,
                        other=bucket.other,
                        inbound_bytes=bucket.inbound_bytes,
                        outbound_bytes=bucket.outbound_bytes,
                        internal_bytes=bucket.internal_bytes,
                    )
                )
            if self.session_id is not None:
                values = {
                    "packets_total": self.stats.packets_total,
                    "bytes_total": self.stats.bytes_total,
                    "events_stored": self.stats.events_stored,
                    "alerts_count": MonitoringSession.alerts_count + len(created),
                }
                db.execute(update(MonitoringSession).where(MonitoringSession.id == self.session_id).values(**values))
            db.flush()
            result["created"] = [alert_to_dict(a) for a in created]
            result["updated"] = [alert_to_dict(a) for a in updated]
        self.stats.alerts += len(result["created"])
        result["new_devices"] = [self.topology.node(d, by_ip, now) for d in new_devices]
        return result

    def _flush_devices(self, db, by_ip: dict, now: float, force: bool) -> None:
        dirty = [d for d in list(self.topology.devices.values()) if d.dirty]
        if not dirty:
            return
        if not force and time.monotonic() - self._last_device_flush < self.DEVICE_FLUSH_SECONDS:
            return
        self._last_device_flush = time.monotonic()
        rows_by_ip: dict[str, Device] = {}
        lookup = [d.ip for d in dirty if d.db_id is None]
        for start in range(0, len(lookup), 500):
            chunk = lookup[start : start + 500]
            for row in db.scalars(select(Device).where(Device.mode == self.mode, Device.ip.in_(chunk))):
                rows_by_ip[row.ip] = row
        known_ids = [d.db_id for d in dirty if d.db_id is not None]
        rows_by_id: dict[int, Device] = {}
        for start in range(0, len(known_ids), 500):
            chunk = known_ids[start : start + 500]
            for row in db.scalars(select(Device).where(Device.id.in_(chunk))):
                rows_by_id[row.id] = row
        pairs: list[tuple[DeviceState, Device]] = []
        for dev in dirty:
            row = rows_by_id.get(dev.db_id) if dev.db_id is not None else rows_by_ip.get(dev.ip)
            if row is None:
                row = Device(
                    mode=self.mode,
                    ip=dev.ip,
                    first_seen=ts_to_dt(dev.first_seen),
                    last_seen=ts_to_dt(dev.last_seen),
                    packets_sent=0,
                    packets_received=0,
                    bytes_sent=0,
                    bytes_received=0,
                    total_events=0,
                )
                db.add(row)
            row.hostname = dev.hostname
            row.device_type = dev.device_type
            row.type_basis = dev.type_basis[:255] if dev.type_basis else None
            row.is_internal = dev.is_internal
            last_seen = ts_to_dt(dev.last_seen)
            if row.last_seen is None or last_seen > row.last_seen:
                row.last_seen = last_seen
            row.packets_sent = (row.packets_sent or 0) + dev.d_packets_sent
            row.packets_received = (row.packets_received or 0) + dev.d_packets_received
            row.bytes_sent = (row.bytes_sent or 0) + dev.d_bytes_sent
            row.bytes_received = (row.bytes_received or 0) + dev.d_bytes_received
            row.total_events = (row.total_events or 0) + dev.d_events
            row.status = self.topology.status_of(dev, by_ip, now)
            dev.reset_deltas()
            dev.dirty = False
            pairs.append((dev, row))
        db.flush()
        for dev, row in pairs:
            dev.db_id = row.id

    def _apply_findings(self, db, findings: list[Finding], now: float) -> tuple[list[ThreatAlert], list[ThreatAlert]]:
        cooldown = float(self.runtime.settings_service.get("alerts").get("cooldown_seconds", 60))
        created: list[ThreatAlert] = []
        updated: dict[int, ThreatAlert] = {}
        data_source = (
            "SIMULATION — synthetic events generated by the NetSentinel Simulation Lab"
            if self.mode == "SIMULATION"
            else "LIVE — passive packet capture"
        )
        for finding in findings:
            rule = RULES_BY_ID[finding.rule_id]
            config = self.engine.rules.get(finding.rule_id)
            base_score = config.base_score if config else rule.base_score
            src_dev = self.topology.devices.get(finding.src_ip) if finding.src_ip else None
            dst_dev = self.topology.devices.get(finding.dst_ip) if finding.dst_ip else None
            target_critical = dst_dev is not None and dst_dev.device_type in CRITICAL_ASSET_TYPES
            source_external = finding.context.get(
                "source_external", self.classifier.is_external(finding.src_ip) if finding.src_ip else False
            )
            existing = self.alerts.get_by_key(finding.dedup_key)
            if (
                existing is not None
                and existing.status != "RESOLVED"
                and finding.last_seen - existing.last_seen <= cooldown
            ):
                row = updated.get(existing.id) or db.get(ThreatAlert, existing.id)
                if row is not None:
                    occurrences = (row.occurrences or 1) + 1
                    observed = max(row.observed_value or 0.0, finding.observed)
                    score, severity, breakdown = compute_risk(
                        base_score=base_score,
                        observed=observed,
                        threshold=finding.threshold,
                        source_external=bool(source_external),
                        target_critical=target_critical,
                        occurrences=occurrences,
                    )
                    row.occurrences = occurrences
                    row.last_seen = ts_to_dt(finding.last_seen)
                    if finding.observed >= (row.observed_value or 0.0):
                        row.observed_value = observed
                        row.description = finding.description
                        row.evidence = {**finding.evidence, "data_source": data_source, "occurrences": occurrences}
                        row.evidence_summary = finding.evidence_summary
                    if score >= (row.risk_score or 0):
                        row.risk_score = score
                        row.severity = severity
                        row.score_breakdown = breakdown
                    updated[row.id] = row
                    existing.last_seen = finding.last_seen
                    existing.occurrences = occurrences
                    existing.severity = row.severity
                    continue
            score, severity, breakdown = compute_risk(
                base_score=base_score,
                observed=finding.observed,
                threshold=finding.threshold,
                source_external=bool(source_external),
                target_critical=target_critical,
                occurrences=1,
            )
            actions = [
                action.format(
                    src=finding.src_ip or "the source host(s)",
                    dst=finding.dst_ip or "the targeted host(s)",
                    port=finding.port if finding.port is not None else "the affected port",
                    service=finding.service or "the service",
                )
                for action in rule.actions
            ]
            row = ThreatAlert(
                session_id=self.session_id,
                mode=self.mode,
                threat_type=rule.threat_type,
                rule_id=finding.rule_id,
                title=rule.title,
                description=finding.description,
                source_ip=finding.src_ip,
                destination_ip=finding.dst_ip,
                source_device_id=src_dev.db_id if src_dev else None,
                destination_device_id=dst_dev.db_id if dst_dev else None,
                severity=severity,
                risk_score=score,
                observed_value=float(finding.observed),
                score_breakdown=breakdown,
                evidence={**finding.evidence, "data_source": data_source},
                evidence_summary=finding.evidence_summary,
                recommended_actions=actions,
                status="OPEN",
                occurrences=1,
                first_seen=ts_to_dt(finding.first_seen),
                last_seen=ts_to_dt(finding.last_seen),
                detected_at=utc_now(),
            )
            db.add(row)
            db.flush()
            created.append(row)
            self.alerts.upsert(
                ActiveAlert(
                    id=row.id,
                    key=finding.dedup_key,
                    rule_id=finding.rule_id,
                    src=finding.src_ip,
                    dst=finding.dst_ip,
                    severity=severity,
                    status="OPEN",
                    first_seen=finding.first_seen,
                    last_seen=finding.last_seen,
                    occurrences=1,
                )
            )
        return created, [row for row in updated.values() if row not in created]

    def load_alert_index(self) -> None:
        """Load recent unresolved alerts from the database (after start-up/reset)."""
        self.alerts.clear()
        window = float(self.runtime.settings_service.get("alerts").get("status_window_minutes", 60)) * 60
        since = ts_to_dt(time.time() - max(window, 3600))
        with self.runtime.db.session() as db:
            rows = db.scalars(
                select(ThreatAlert).where(
                    ThreatAlert.mode == self.mode,
                    ThreatAlert.status != "RESOLVED",
                    ThreatAlert.last_seen >= since,
                )
            ).all()
            for row in rows:
                self.alerts.upsert(
                    ActiveAlert(
                        id=row.id,
                        key=f"db:{row.id}",
                        rule_id=row.rule_id,
                        src=row.source_ip,
                        dst=row.destination_ip,
                        severity=row.severity,
                        status=row.status,
                        first_seen=dt_to_ts(row.first_seen),
                        last_seen=dt_to_ts(row.last_seen),
                        occurrences=row.occurrences,
                    )
                )


class EventProcessor:
    """Single consumer of the event queue; owns all pipeline persistence."""

    def __init__(self, runtime: "Runtime"):
        self.runtime = runtime
        self.queue: asyncio.Queue[NetworkEvent] = asyncio.Queue(maxsize=100_000)
        self.dropped = 0
        self.processed = 0
        self._flush_requests: dict[str, list[asyncio.Future]] = {}

    def submit(self, ev: NetworkEvent) -> bool:
        try:
            self.queue.put_nowait(ev)
            return True
        except asyncio.QueueFull:
            self.dropped += 1
            return False

    def submit_many(self, events: list[NetworkEvent]) -> None:
        for ev in events:
            if not self.submit(ev):
                break

    def request_flush(self, mode: str) -> asyncio.Future:
        """Ask the processor loop to flush a pipeline now; the future resolves afterwards."""
        future = asyncio.get_running_loop().create_future()
        self._flush_requests.setdefault(mode, []).append(future)
        return future

    async def run(self) -> None:
        last_flush = {mode: time.monotonic() for mode in self.runtime.pipelines}
        while True:
            batch: list[NetworkEvent] = []
            try:
                batch.append(await asyncio.wait_for(self.queue.get(), timeout=0.25))
                while len(batch) < 2000:
                    batch.append(self.queue.get_nowait())
            except (asyncio.TimeoutError, asyncio.QueueEmpty):
                pass
            for ev in batch:
                pipeline = self.runtime.pipelines.get(ev.mode)
                if pipeline is None or not pipeline.active or ev.session_id != pipeline.session_id:
                    continue
                try:
                    pipeline.process_event(ev)
                    self.processed += 1
                except Exception:  # pragma: no cover - defensive
                    logger.exception("Failed to process event %s", ev)
            now = time.monotonic()
            for mode, pipeline in self.runtime.pipelines.items():
                requested = self._flush_requests.pop(mode, None)
                periodic = pipeline.active and now - pipeline._last_snapshot >= pipeline.SNAPSHOT_SECONDS
                due = pipeline.has_findings() or (pipeline.has_pending() and now - last_flush.get(mode, 0) >= 1.0)
                if due or periodic or requested:
                    last_flush[mode] = now
                    if periodic or requested:
                        pipeline._last_snapshot = now
                    await self.flush(pipeline, periodic=bool(periodic or requested))
                for future in requested or []:
                    if not future.done():
                        future.set_result(True)

    async def flush(self, pipeline: ModePipeline, periodic: bool = False) -> None:
        try:
            result = await asyncio.to_thread(pipeline.persist, periodic)
        except Exception:
            logger.exception("Persisting %s data failed", pipeline.mode)
            return
        ws = self.runtime.ws
        for device in result.get("new_devices", []):
            ws.broadcast("device_new", {"mode": pipeline.mode, "device": device})
        for alert in result.get("created", []):
            ws.broadcast("alert", alert)
        for alert in result.get("updated", []):
            ws.broadcast("alert_update", alert)
        if result.get("created") or result.get("updated"):
            self.runtime.on_alerts(pipeline.mode, result.get("created", []), result.get("updated", []))
