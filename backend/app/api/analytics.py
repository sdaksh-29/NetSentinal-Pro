"""Historical traffic and threat analytics."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..responses import ok
from ..runtime import Runtime
from ..services.analytics import resolve_period, threat_analytics, traffic_analytics
from ..services.queries import parse_mode
from .deps import get_runtime

router = APIRouter(tags=["analytics"])


@router.get("/api/analytics/traffic", summary="Traffic over time, protocols, direction, top talkers, activity")
def analytics_traffic(
    mode: str | None = Query(None),
    range: str | None = Query("1h", description="15m | 1h | 6h | 24h | 7d | 30d | custom"),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    runtime: Runtime = Depends(get_runtime),
):
    start, end, key = resolve_period(range, date_from, date_to, "1h")
    with runtime.db.session() as db:
        return ok(traffic_analytics(db, parse_mode(mode), start, end, key))


@router.get("/api/analytics/threats", summary="Alerts by severity, category, status, source and time")
def analytics_threats(
    mode: str | None = Query(None),
    range: str | None = Query("24h"),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    runtime: Runtime = Depends(get_runtime),
):
    start, end, key = resolve_period(range, date_from, date_to, "24h")
    with runtime.db.session() as db:
        return ok(threat_analytics(db, parse_mode(mode), start, end, key))
