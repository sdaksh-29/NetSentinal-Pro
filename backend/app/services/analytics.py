"""
NetSentinel Pro — historical analytics (pandas aggregation over SQLite).

All figures come from stored ``traffic_snapshots``, ``network_events`` and
``threat_alerts`` — nothing is estimated or generated.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta

import pandas as pd
from sqlalchemy import func, select

from ..models import NetworkEventRecord, ThreatAlert, TrafficSnapshot
from ..netutils import dt_to_ts, iso, ts_to_dt, utc_now
from ..responses import ApiError
from ..scoring import SEVERITIES
from .queries import parse_date_param

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
NICE_BUCKETS = [10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]
TRAFFIC_COLUMNS = ["packets", "bytes", "tcp", "udp", "icmp", "dns", "other", "inbound_bytes", "outbound_bytes", "internal_bytes"]


def resolve_period(range_key: str | None, date_from: str | None, date_to: str | None, default: str = "1h") -> tuple[datetime, datetime, str]:
    range_key = (range_key or default).lower()
    if range_key == "custom" or (date_from and date_to and range_key not in RANGES):
        start = parse_date_param(date_from, "date_from")
        end = parse_date_param(date_to, "date_to", end=True)
        if start is None or end is None:
            raise ApiError(422, "VALIDATION_ERROR", "Custom range needs date_from and date_to",
                           [{"field": "date_from", "message": "required for range=custom"}])
        if start >= end:
            raise ApiError(422, "VALIDATION_ERROR", "Invalid date range", [{"field": "date_from", "message": "must be before date_to"}])
        if end - start > timedelta(days=366):
            raise ApiError(422, "VALIDATION_ERROR", "Range too large", [{"field": "date_to", "message": "maximum range is 366 days"}])
        return start, end, "custom"
    if range_key not in RANGES:
        raise ApiError(422, "VALIDATION_ERROR", "Invalid range",
                       [{"field": "range", "message": f"allowed: {', '.join(list(RANGES) + ['custom'])}"}])
    end = utc_now()
    return end - timedelta(seconds=RANGES[range_key]), end, range_key


def choose_bucket(start: datetime, end: datetime, max_points: int = 120) -> int:
    span = max(1.0, (end - start).total_seconds())
    for bucket in NICE_BUCKETS:
        if span / bucket <= max_points:
            return bucket
    return int(math.ceil(span / max_points))


def _bucket_index(start: datetime, end: datetime, bucket: int) -> list[int]:
    first = int(dt_to_ts(start)) // bucket * bucket
    last = int(dt_to_ts(end)) // bucket * bucket
    return list(range(first, last + 1, bucket))


def traffic_analytics(db, mode: str | None, start: datetime, end: datetime, range_key: str) -> dict:
    bucket = choose_bucket(start, end)
    query = select(TrafficSnapshot.bucket_start, *[getattr(TrafficSnapshot, c) for c in TRAFFIC_COLUMNS]).where(
        TrafficSnapshot.bucket_start >= start, TrafficSnapshot.bucket_start < end
    )
    if mode:
        query = query.where(TrafficSnapshot.mode == mode)
    rows = db.execute(query).all()
    df = pd.DataFrame(rows, columns=["bucket_start", *TRAFFIC_COLUMNS])
    has_traffic = not df.empty
    index = _bucket_index(start, end, bucket)
    if has_traffic:
        df["epoch"] = df["bucket_start"].map(lambda d: int(dt_to_ts(d)) // bucket * bucket)
        grouped = df.groupby("epoch")[TRAFFIC_COLUMNS].sum().reindex(index, fill_value=0)
        totals = df[TRAFFIC_COLUMNS].sum()
    else:
        grouped = pd.DataFrame(0, index=index, columns=TRAFFIC_COLUMNS)
        totals = pd.Series(0, index=TRAFFIC_COLUMNS)
    series = [
        {"t": iso(float(epoch)), **{col: int(grouped.at[epoch, col]) for col in TRAFFIC_COLUMNS if col != "internal_bytes"}}
        for epoch in grouped.index
    ]

    event_conditions = [NetworkEventRecord.timestamp >= start, NetworkEventRecord.timestamp < end]
    alert_conditions = [ThreatAlert.detected_at >= start, ThreatAlert.detected_at < end]
    if mode:
        event_conditions.append(NetworkEventRecord.mode == mode)
        alert_conditions.append(ThreatAlert.mode == mode)

    def top(column):
        result = db.execute(
            select(column, func.count().label("n"))
            .where(*event_conditions, column.isnot(None))
            .group_by(column)
            .order_by(func.count().desc())
            .limit(10)
        )
        return [{"ip": ip, "events": int(n)} for ip, n in result]

    event_times = db.execute(
        select(func.strftime("%s", NetworkEventRecord.timestamp).label("epoch"), func.count())
        .where(*event_conditions)
        .group_by("epoch")
    ).all()
    alert_times = db.execute(
        select(func.strftime("%s", ThreatAlert.detected_at).label("epoch"), func.count())
        .where(*alert_conditions)
        .group_by("epoch")
    ).all()
    activity = {epoch: {"events": 0, "alerts": 0} for epoch in index}
    for epoch, count in event_times:
        key = int(epoch) // bucket * bucket
        if key in activity:
            activity[key]["events"] += int(count)
    for epoch, count in alert_times:
        key = int(epoch) // bucket * bucket
        if key in activity:
            activity[key]["alerts"] += int(count)
    total_events = sum(v["events"] for v in activity.values())
    total_alerts = sum(v["alerts"] for v in activity.values())
    return {
        "mode": mode or "ALL",
        "range": range_key,
        "period_start": iso(start),
        "period_end": iso(end),
        "bucket_seconds": bucket,
        "series": series,
        "protocol_totals": {
            "TCP": int(totals["tcp"]),
            "UDP": int(totals["udp"]),
            "ICMP": int(totals["icmp"]),
            "DNS": int(totals["dns"]),
            "OTHER": int(totals["other"]),
        },
        "direction_totals": {
            "inbound_bytes": int(totals["inbound_bytes"]),
            "outbound_bytes": int(totals["outbound_bytes"]),
            "internal_bytes": int(totals["internal_bytes"]),
        },
        "totals": {"packets": int(totals["packets"]), "bytes": int(totals["bytes"]), "events": total_events, "alerts": total_alerts},
        "top_sources": top(NetworkEventRecord.src_ip),
        "top_destinations": top(NetworkEventRecord.dst_ip),
        "activity_timeline": [{"t": iso(float(epoch)), **values} for epoch, values in activity.items()],
        "has_data": bool(has_traffic or total_events or total_alerts),
    }


def threat_analytics(db, mode: str | None, start: datetime, end: datetime, range_key: str) -> dict:
    bucket = choose_bucket(start, end, max_points=60)
    conditions = [ThreatAlert.detected_at >= start, ThreatAlert.detected_at < end]
    if mode:
        conditions.append(ThreatAlert.mode == mode)
    rows = db.execute(
        select(
            ThreatAlert.detected_at, ThreatAlert.severity, ThreatAlert.threat_type, ThreatAlert.status,
            ThreatAlert.rule_id, ThreatAlert.source_ip, ThreatAlert.risk_score,
        ).where(*conditions)
    ).all()
    df = pd.DataFrame(rows, columns=["detected_at", "severity", "threat_type", "status", "rule_id", "source_ip", "risk_score"])
    index = _bucket_index(start, end, bucket)
    by_severity = {sev: 0 for sev in SEVERITIES}
    by_type = {t: 0 for t in ("PORT_SCAN", "BRUTE_FORCE", "SUSPICIOUS_OUTBOUND", "SYN_FLOOD", "ICMP_ANOMALY", "DNS_ANOMALY")}
    by_status = {s: 0 for s in ("OPEN", "ACKNOWLEDGED", "RESOLVED")}
    if df.empty:
        timeline = [{"t": iso(float(epoch)), **{sev: 0 for sev in SEVERITIES}} for epoch in index]
        return {
            "mode": mode or "ALL", "range": range_key, "period_start": iso(start), "period_end": iso(end),
            "total": 0, "by_severity": by_severity, "by_type": by_type, "by_status": by_status, "by_rule": [],
            "top_sources": [], "timeline": timeline, "bucket_seconds": bucket, "has_data": False,
        }
    by_severity.update({k: int(v) for k, v in df["severity"].value_counts().items()})
    by_type.update({k: int(v) for k, v in df["threat_type"].value_counts().items()})
    by_status.update({k: int(v) for k, v in df["status"].value_counts().items()})
    by_rule = [{"rule_id": k, "count": int(v)} for k, v in df["rule_id"].value_counts().items()]
    rank = {sev: i for i, sev in enumerate(SEVERITIES)}
    sources = df.dropna(subset=["source_ip"]).copy()
    top_sources = []
    if not sources.empty:
        sources["rank"] = sources["severity"].map(rank)
        grouped = sources.groupby("source_ip").agg(alerts=("severity", "size"), max_rank=("rank", "max"), max_risk=("risk_score", "max"))
        grouped = grouped.sort_values(["max_rank", "alerts", "max_risk"], ascending=False).head(10)
        top_sources = [
            {"ip": ip, "alerts": int(r.alerts), "max_severity": SEVERITIES[int(r.max_rank)], "max_risk_score": int(r.max_risk)}
            for ip, r in grouped.iterrows()
        ]
    df["epoch"] = df["detected_at"].map(lambda d: int(dt_to_ts(d)) // bucket * bucket)
    pivot = df.pivot_table(index="epoch", columns="severity", values="rule_id", aggfunc="count", fill_value=0)
    pivot = pivot.reindex(index=index, columns=list(SEVERITIES), fill_value=0)
    timeline = [{"t": iso(float(epoch)), **{sev: int(pivot.at[epoch, sev]) for sev in SEVERITIES}} for epoch in pivot.index]
    return {
        "mode": mode or "ALL",
        "range": range_key,
        "period_start": iso(start),
        "period_end": iso(end),
        "total": int(len(df)),
        "by_severity": by_severity,
        "by_type": by_type,
        "by_status": by_status,
        "by_rule": by_rule,
        "top_sources": top_sources,
        "timeline": timeline,
        "bucket_seconds": bucket,
        "has_data": True,
    }
