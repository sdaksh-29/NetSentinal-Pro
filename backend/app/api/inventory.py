"""Device inventory, stored network events and monitoring sessions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..responses import ok, paginated
from ..runtime import Runtime
from ..services.queries import device_detail, list_devices, list_events, list_sessions, parse_date_param, parse_mode
from .deps import Pagination, get_runtime

router = APIRouter(tags=["inventory"])


@router.get("/api/devices", summary="Device inventory (identified by IP; roles are inferred)")
def devices(
    mode: str | None = Query(None),
    search: str | None = Query(None, max_length=64),
    status: str | None = Query(None, description="normal,suspicious,high,critical,inactive"),
    device_type: str | None = Query(None, description="router,gateway,server,client,unknown"),
    sort: str = Query("-last_seen"),
    pagination: Pagination = Depends(),
    runtime: Runtime = Depends(get_runtime),
):
    window = int(runtime.settings_service.get("alerts").get("status_window_minutes", 60))
    with runtime.db.session() as db:
        items, total = list_devices(
            db, parse_mode(mode), search, status, device_type, sort, pagination.page, pagination.page_size, window
        )
    return paginated(items, total, pagination.page, pagination.page_size)


@router.get("/api/devices/{device_id}", summary="Device details: peers, recent events, related alerts, activity")
def device(device_id: int, runtime: Runtime = Depends(get_runtime)):
    window = int(runtime.settings_service.get("alerts").get("status_window_minutes", 60))
    with runtime.db.session() as db:
        return ok(device_detail(db, device_id, window))


@router.get("/api/events", summary="Stored network events (metadata only)")
def events(
    mode: str | None = Query(None),
    session_id: int | None = Query(None, ge=1),
    ip: str | None = Query(None, max_length=64),
    protocol: str | None = Query(None),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    pagination: Pagination = Depends(),
    runtime: Runtime = Depends(get_runtime),
):
    start = parse_date_param(date_from, "date_from")
    end = parse_date_param(date_to, "date_to", end=True)
    with runtime.db.session() as db:
        items, total = list_events(
            db, parse_mode(mode), session_id, ip, protocol, start, end, pagination.page, pagination.page_size
        )
    return paginated(items, total, pagination.page, pagination.page_size)


@router.get("/api/sessions", summary="Monitoring sessions (live capture runs and simulation sessions)")
def sessions(mode: str | None = Query(None), pagination: Pagination = Depends(), runtime: Runtime = Depends(get_runtime)):
    with runtime.db.session() as db:
        items, total = list_sessions(db, parse_mode(mode), pagination.page, pagination.page_size)
    return paginated(items, total, pagination.page, pagination.page_size)
