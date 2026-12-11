"""
NetSentinel Pro — shared database queries (threats, devices, events, sessions, overview).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select

from ..models import Device, InvestigationNote, MonitoringSession, NetworkEventRecord, ThreatAlert
from ..netutils import parse_datetime, ts_to_dt, utc_now
from ..responses import ApiError
from ..rules import THREAT_TYPES
from ..scoring import SEVERITIES
from ..serializers import alert_to_dict, device_to_dict, event_to_dict, session_to_dict

MODES = {"LIVE", "SIMULATION"}
STATUSES = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}
SEVERITY_CASE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
STATUS_FROM_RANK = {4: "critical", 3: "high", 2: "suspicious", 1: "suspicious"}


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse_mode(value: str | None, allow_all: bool = True) -> str | None:
    """Return 'LIVE' / 'SIMULATION' or None for ALL."""
    if value is None or value == "":
        return None
    upper = value.strip().upper()
    if upper == "ALL" and allow_all:
        return None
    if upper not in MODES:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid mode", [{"field": "mode", "message": "must be LIVE, SIMULATION or ALL"}])
    return upper


def parse_list(value: str | None, allowed: set[str], field_name: str) -> list[str]:
    if not value:
        return []
    items = [item.strip().upper() for item in value.split(",") if item.strip()]
    bad = [item for item in items if item not in allowed]
    if bad:
        raise ApiError(
            422,
            "VALIDATION_ERROR",
            f"Invalid {field_name}",
            [{"field": field_name, "message": f"unknown value(s): {', '.join(bad)}; allowed: {', '.join(sorted(allowed))}"}],
        )
    return items


def parse_date_param(value: str | None, field_name: str, end: bool = False) -> datetime | None:
    try:
        return parse_datetime(value, end_of_day=end)
    except (ValueError, TypeError):
        raise ApiError(
            422,
            "VALIDATION_ERROR",
            f"Invalid {field_name}",
            [{"field": field_name, "message": "use YYYY-MM-DD or an ISO-8601 date-time"}],
        )


# ── threats ─────────────────────────────────────────────────────────────────
@dataclass
class ThreatFilters:
    mode: str | None = None
    severity: list[str] = field(default_factory=list)
    threat_type: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    search: str | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    session_id: int | None = None
    sort: str = "-detected_at"


_THREAT_SORTS = {
    "-detected_at": (ThreatAlert.detected_at.desc(), ThreatAlert.id.desc()),
    "detected_at": (ThreatAlert.detected_at.asc(), ThreatAlert.id.asc()),
    "-risk_score": (ThreatAlert.risk_score.desc(), ThreatAlert.detected_at.desc()),
    "risk_score": (ThreatAlert.risk_score.asc(), ThreatAlert.detected_at.desc()),
    "-last_seen": (ThreatAlert.last_seen.desc(), ThreatAlert.id.desc()),
}


def build_threat_filters(
    mode=None, severity=None, threat_type=None, status=None, search=None, date_from=None, date_to=None,
    session_id=None, sort=None,
) -> ThreatFilters:
    if sort and sort not in _THREAT_SORTS:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid sort", [{"field": "sort", "message": f"allowed: {', '.join(_THREAT_SORTS)}"}])
    filters = ThreatFilters(
        mode=parse_mode(mode),
        severity=parse_list(severity, set(SEVERITIES), "severity"),
        threat_type=parse_list(threat_type, set(THREAT_TYPES), "threat_type"),
        status=parse_list(status, STATUSES, "status"),
        search=(search or "").strip()[:64] or None,
        date_from=parse_date_param(date_from, "date_from"),
        date_to=parse_date_param(date_to, "date_to", end=True),
        session_id=session_id,
        sort=sort or "-detected_at",
    )
    if filters.date_from and filters.date_to and filters.date_from > filters.date_to:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid date range", [{"field": "date_from", "message": "must be before date_to"}])
    return filters


def _apply_threat_filters(query, f: ThreatFilters):
    if f.mode:
        query = query.where(ThreatAlert.mode == f.mode)
    if f.severity:
        query = query.where(ThreatAlert.severity.in_(f.severity))
    if f.threat_type:
        query = query.where(ThreatAlert.threat_type.in_(f.threat_type))
    if f.status:
        query = query.where(ThreatAlert.status.in_(f.status))
    if f.search:
        pattern = f"%{escape_like(f.search)}%"
        query = query.where(
            or_(ThreatAlert.source_ip.like(pattern, escape="\\"), ThreatAlert.destination_ip.like(pattern, escape="\\"))
        )
    if f.date_from:
        query = query.where(ThreatAlert.detected_at >= f.date_from)
    if f.date_to:
        query = query.where(ThreatAlert.detected_at < f.date_to)
    if f.session_id:
        query = query.where(ThreatAlert.session_id == f.session_id)
    return query


def _notes_subquery():
    return (
        select(InvestigationNote.alert_id.label("alert_id"), func.count(InvestigationNote.id).label("n"))
        .group_by(InvestigationNote.alert_id)
        .subquery()
    )


def list_threats(db, f: ThreatFilters, page: int, page_size: int) -> tuple[list[dict], int]:
    total = int(db.scalar(_apply_threat_filters(select(func.count(ThreatAlert.id)), f)) or 0)
    notes = _notes_subquery()
    query = select(ThreatAlert, func.coalesce(notes.c.n, 0)).outerjoin(notes, notes.c.alert_id == ThreatAlert.id)
    query = _apply_threat_filters(query, f).order_by(*_THREAT_SORTS[f.sort]).offset((page - 1) * page_size).limit(page_size)
    return [alert_to_dict(alert, notes_count=int(n)) for alert, n in db.execute(query)], total


def iter_threats(db, f: ThreatFilters, limit: int = 100_000):
    query = _apply_threat_filters(select(ThreatAlert), f).order_by(*_THREAT_SORTS[f.sort]).limit(limit)
    yield from db.scalars(query)


def recent_alerts(db, limit: int = 20, mode: str | None = None) -> list[dict]:
    notes = _notes_subquery()
    query = select(ThreatAlert, func.coalesce(notes.c.n, 0)).outerjoin(notes, notes.c.alert_id == ThreatAlert.id)
    if mode:
        query = query.where(ThreatAlert.mode == mode)
    query = query.order_by(ThreatAlert.detected_at.desc(), ThreatAlert.id.desc()).limit(limit)
    return [alert_to_dict(alert, notes_count=int(n)) for alert, n in db.execute(query)]


def alert_detail(db, alert_id: int) -> dict:
    alert = db.get(ThreatAlert, alert_id)
    if alert is None:
        raise ApiError(404, "NOT_FOUND", f"Alert {alert_id} was not found")
    notes = list(
        db.scalars(select(InvestigationNote).where(InvestigationNote.alert_id == alert_id).order_by(InvestigationNote.created_at))
    )
    return alert_to_dict(alert, notes=notes)


# ── devices ─────────────────────────────────────────────────────────────────
DEVICE_SORTS = {
    "last_seen": Device.last_seen.asc(),
    "-last_seen": Device.last_seen.desc(),
    "first_seen": Device.first_seen.asc(),
    "-first_seen": Device.first_seen.desc(),
    "ip": Device.ip.asc(),
    "-ip": Device.ip.desc(),
    "total_events": Device.total_events.asc(),
    "-total_events": Device.total_events.desc(),
}
DEVICE_TYPES = {"router", "gateway", "server", "client", "unknown"}
DEVICE_STATUSES = {"normal", "suspicious", "high", "critical", "inactive"}


def _alert_count_columns(window_start: datetime):
    involves = and_(
        ThreatAlert.mode == Device.mode,
        or_(ThreatAlert.source_ip == Device.ip, ThreatAlert.destination_ip == Device.ip),
    )
    total = select(func.count(ThreatAlert.id)).where(involves).correlate(Device).scalar_subquery()
    open_count = (
        select(func.count(ThreatAlert.id)).where(involves, ThreatAlert.status != "RESOLVED").correlate(Device).scalar_subquery()
    )
    rank = case(*[(ThreatAlert.severity == sev, r) for sev, r in SEVERITY_CASE_RANK.items()], else_=0)
    max_rank = (
        select(func.max(rank))
        .where(involves, ThreatAlert.status != "RESOLVED", ThreatAlert.last_seen >= window_start)
        .correlate(Device)
        .scalar_subquery()
    )
    return total, open_count, max_rank


def device_status(last_seen: datetime | None, max_rank: int | None, now: datetime) -> str:
    if max_rank:
        return STATUS_FROM_RANK[int(max_rank)]
    if last_seen is None or (now - last_seen).total_seconds() > 300:
        return "inactive"
    return "normal"


def list_devices(
    db, mode: str | None, search: str | None, status: str | None, device_type: str | None, sort: str,
    page: int, page_size: int, status_window_minutes: int,
) -> tuple[list[dict], int]:
    if sort not in DEVICE_SORTS:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid sort", [{"field": "sort", "message": f"allowed: {', '.join(DEVICE_SORTS)}"}])
    statuses = [s.lower() for s in parse_list(status, {s.upper() for s in DEVICE_STATUSES}, "status")]
    types = [t.lower() for t in parse_list(device_type, {t.upper() for t in DEVICE_TYPES}, "device_type")]
    now = utc_now()
    total_col, open_col, rank_col = _alert_count_columns(now - timedelta(minutes=status_window_minutes))
    query = select(Device, total_col, open_col, rank_col)
    if mode:
        query = query.where(Device.mode == mode)
    if types:
        query = query.where(Device.device_type.in_(types))
    if search:
        pattern = f"%{escape_like(search.strip()[:64])}%"
        query = query.where(or_(Device.ip.like(pattern, escape="\\"), Device.hostname.like(pattern, escape="\\")))
    query = query.order_by(DEVICE_SORTS[sort], Device.id.desc()).limit(10_000)
    items = []
    for device, total, open_count, max_rank in db.execute(query):
        current = device_status(device.last_seen, max_rank, now)
        if statuses and current not in statuses:
            continue
        items.append(device_to_dict(device, int(total or 0), int(open_count or 0), current))
    start = (page - 1) * page_size
    return items[start : start + page_size], len(items)


def device_detail(db, device_id: int, status_window_minutes: int) -> dict:
    device = db.get(Device, device_id)
    if device is None:
        raise ApiError(404, "NOT_FOUND", f"Device {device_id} was not found")
    now = utc_now()
    total_col, open_col, rank_col = _alert_count_columns(now - timedelta(minutes=status_window_minutes))
    row = db.execute(select(total_col, open_col, rank_col).select_from(Device).where(Device.id == device_id)).one()
    data = device_to_dict(device, int(row[0] or 0), int(row[1] or 0), device_status(device.last_seen, row[2], now))

    peers: dict[str, dict] = {}
    outbound = db.execute(
        select(NetworkEventRecord.dst_ip, func.count(), func.sum(NetworkEventRecord.size))
        .where(NetworkEventRecord.mode == device.mode, NetworkEventRecord.src_ip == device.ip, NetworkEventRecord.dst_ip.isnot(None))
        .group_by(NetworkEventRecord.dst_ip)
    )
    for ip, count, size in outbound:
        peers[ip] = {"ip": ip, "events": int(count), "bytes": int(size or 0), "directions": {"outbound"}}
    inbound = db.execute(
        select(NetworkEventRecord.src_ip, func.count(), func.sum(NetworkEventRecord.size))
        .where(NetworkEventRecord.mode == device.mode, NetworkEventRecord.dst_ip == device.ip, NetworkEventRecord.src_ip.isnot(None))
        .group_by(NetworkEventRecord.src_ip)
    )
    for ip, count, size in inbound:
        entry = peers.setdefault(ip, {"ip": ip, "events": 0, "bytes": 0, "directions": set()})
        entry["events"] += int(count)
        entry["bytes"] += int(size or 0)
        entry["directions"].add("inbound")
    peer_list = sorted(peers.values(), key=lambda p: p["events"], reverse=True)[:25]
    for peer in peer_list:
        directions = peer.pop("directions")
        peer["direction"] = "both" if len(directions) == 2 else next(iter(directions))
    data["peers"] = peer_list

    involves = or_(NetworkEventRecord.src_ip == device.ip, NetworkEventRecord.dst_ip == device.ip)
    events = db.scalars(
        select(NetworkEventRecord)
        .where(NetworkEventRecord.mode == device.mode, involves)
        .order_by(NetworkEventRecord.timestamp.desc())
        .limit(20)
    )
    data["recent_events"] = [event_to_dict(e) for e in events]
    alerts = db.scalars(
        select(ThreatAlert)
        .where(ThreatAlert.mode == device.mode, or_(ThreatAlert.source_ip == device.ip, ThreatAlert.destination_ip == device.ip))
        .order_by(ThreatAlert.detected_at.desc())
        .limit(20)
    )
    data["alerts"] = [alert_to_dict(a) for a in alerts]

    end = device.last_seen or now
    start = end - timedelta(minutes=30)
    rows = db.execute(
        select(func.strftime("%Y-%m-%dT%H:%M:00Z", NetworkEventRecord.timestamp).label("minute"), func.count())
        .where(NetworkEventRecord.mode == device.mode, involves, NetworkEventRecord.timestamp >= start, NetworkEventRecord.timestamp <= end)
        .group_by("minute")
        .order_by("minute")
    )
    data["activity"] = [{"t": minute, "events": int(count)} for minute, count in rows]
    return data


# ── events / sessions ───────────────────────────────────────────────────────
def list_events(db, mode, session_id, ip, protocol, date_from, date_to, page, page_size) -> tuple[list[dict], int]:
    conditions = []
    if mode:
        conditions.append(NetworkEventRecord.mode == mode)
    if session_id:
        conditions.append(NetworkEventRecord.session_id == session_id)
    if ip:
        pattern = f"%{escape_like(ip.strip()[:64])}%"
        conditions.append(or_(NetworkEventRecord.src_ip.like(pattern, escape="\\"), NetworkEventRecord.dst_ip.like(pattern, escape="\\")))
    if protocol:
        protocols = parse_list(protocol, {"TCP", "UDP", "ICMP", "DNS", "OTHER"}, "protocol")
        conditions.append(NetworkEventRecord.protocol.in_(protocols))
    if date_from:
        conditions.append(NetworkEventRecord.timestamp >= date_from)
    if date_to:
        conditions.append(NetworkEventRecord.timestamp < date_to)
    total = int(db.scalar(select(func.count(NetworkEventRecord.id)).where(*conditions)) or 0)
    rows = db.scalars(
        select(NetworkEventRecord)
        .where(*conditions)
        .order_by(NetworkEventRecord.timestamp.desc(), NetworkEventRecord.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return [event_to_dict(e) for e in rows], total


def iter_events(db, mode, session_id, ip, protocol, date_from, date_to, limit: int = 100_000):
    conditions = []
    if mode:
        conditions.append(NetworkEventRecord.mode == mode)
    if session_id:
        conditions.append(NetworkEventRecord.session_id == session_id)
    if ip:
        pattern = f"%{escape_like(ip.strip()[:64])}%"
        conditions.append(or_(NetworkEventRecord.src_ip.like(pattern, escape="\\"), NetworkEventRecord.dst_ip.like(pattern, escape="\\")))
    if protocol:
        conditions.append(NetworkEventRecord.protocol.in_(parse_list(protocol, {"TCP", "UDP", "ICMP", "DNS", "OTHER"}, "protocol")))
    if date_from:
        conditions.append(NetworkEventRecord.timestamp >= date_from)
    if date_to:
        conditions.append(NetworkEventRecord.timestamp < date_to)
    query = select(NetworkEventRecord).where(*conditions).order_by(NetworkEventRecord.timestamp.asc()).limit(limit)
    yield from db.execute(query.execution_options(yield_per=2000)).scalars()


def list_sessions(db, mode, page, page_size) -> tuple[list[dict], int]:
    conditions = [MonitoringSession.mode == mode] if mode else []
    total = int(db.scalar(select(func.count(MonitoringSession.id)).where(*conditions)) or 0)
    rows = db.scalars(
        select(MonitoringSession)
        .where(*conditions)
        .order_by(MonitoringSession.started_at.desc(), MonitoringSession.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return [session_to_dict(s) for s in rows], total


# ── overview ────────────────────────────────────────────────────────────────
def overview(db, runtime, mode: str) -> dict:
    pipeline = runtime.pipelines[mode]
    current_session = pipeline.session_id if pipeline.active else None
    session_filter = [MonitoringSession.mode == mode]
    if current_session:
        session_filter.append(MonitoringSession.id != current_session)
    packets_db, bytes_db = db.execute(
        select(func.coalesce(func.sum(MonitoringSession.packets_total), 0), func.coalesce(func.sum(MonitoringSession.bytes_total), 0)).where(
            *session_filter
        )
    ).one()
    packets = int(packets_db) + (pipeline.stats.packets_total if current_session else 0)
    nbytes = int(bytes_db) + (pipeline.stats.bytes_total if current_session else 0)
    events_stored = int(db.scalar(select(func.count(NetworkEventRecord.id)).where(NetworkEventRecord.mode == mode)) or 0)
    alerts_total = int(db.scalar(select(func.count(ThreatAlert.id)).where(ThreatAlert.mode == mode)) or 0)
    active = int(
        db.scalar(select(func.count(ThreatAlert.id)).where(ThreatAlert.mode == mode, ThreatAlert.status != "RESOLVED")) or 0
    )
    critical = int(
        db.scalar(
            select(func.count(ThreatAlert.id)).where(
                ThreatAlert.mode == mode, ThreatAlert.status != "RESOLVED", ThreatAlert.severity == "CRITICAL"
            )
        )
        or 0
    )
    devices = int(db.scalar(select(func.count(Device.id)).where(Device.mode == mode)) or 0)
    session_row = db.scalar(
        select(MonitoringSession).where(MonitoringSession.mode == mode).order_by(MonitoringSession.started_at.desc()).limit(1)
    )
    pps, bps = pipeline.stats.rates(time.time()) if pipeline.active else (0.0, 0.0)
    return {
        "mode": mode,
        "state": runtime.state,
        "totals": {
            "packets_analyzed": packets,
            "bytes_analyzed": nbytes,
            "events_stored": events_stored,
            "alerts_total": alerts_total,
            "active_threats": active,
            "critical_threats": critical,
            "devices_monitored": devices,
        },
        "rates": {"packets_per_second": round(pps, 1), "throughput_bps": round(bps, 1)},
        "session": session_to_dict(session_row) if session_row else None,
        "recent_alerts": recent_alerts(db, 5, mode),
    }
