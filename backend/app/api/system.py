"""Health, dashboard overview, live traffic statistics, settings and database management."""

from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Body, Depends, Query

from ..netutils import iso
from ..responses import ApiError, ok
from ..runtime import Runtime
from ..schemas import DatabaseResetRequest
from ..services.queries import overview, parse_mode
from .deps import get_runtime

router = APIRouter()


def health_payload(runtime: Runtime) -> dict:
    database = runtime.db.check()
    return {
        "status": "ok" if database["status"] == "ok" else "degraded",
        "version": runtime.settings.version,
        "started_at": iso(runtime.started_at),
        "uptime_seconds": int(time.time() - runtime.started_at),
        "state": runtime.state,
        "database": database,
        "capture": runtime.capture.cached_capabilities(),
        "websocket_clients": runtime.ws.count,
        "events_processed": runtime.processor.processed,
        "events_dropped": runtime.processor.dropped,
    }


@router.get("/api/health", tags=["system"], summary="Backend, database and capture health")
def api_health(runtime: Runtime = Depends(get_runtime)):
    return ok(health_payload(runtime))


@router.get("/health", tags=["system"], summary="Legacy health endpoint (original NetSentinel)")
def legacy_health(runtime: Runtime = Depends(get_runtime)):
    payload = health_payload(runtime)
    # keep the original keys used by simulate_attack.py
    payload["clients"] = runtime.ws.count
    payload["active_threats"] = sum(
        1 for p in runtime.pipelines.values() for a in p.alerts.alerts.values() if a.status != "RESOLVED"
    )
    return payload


@router.get("/api/dashboard/overview", tags=["dashboard"], summary="Security overview metrics for one mode")
def dashboard_overview(mode: str | None = Query(None), runtime: Runtime = Depends(get_runtime)):
    selected = parse_mode(mode, allow_all=False) or runtime.default_view_mode()
    with runtime.db.session() as db:
        return ok(overview(db, runtime, selected))


@router.get("/api/traffic/statistics", tags=["traffic"], summary="Real-time traffic statistics (in memory)")
def traffic_statistics(mode: str | None = Query(None), runtime: Runtime = Depends(get_runtime)):
    selected = parse_mode(mode, allow_all=False) or runtime.default_view_mode()
    return ok(runtime.pipelines[selected].stats.to_dict(include_series=True))


@router.get("/api/settings", tags=["settings"], summary="All settings, detection rules and database information")
def get_settings(runtime: Runtime = Depends(get_runtime)):
    return ok(runtime.settings_service.payload())


@router.put("/api/settings", tags=["settings"], summary="Update settings and/or detection rules (validated)")
def put_settings(body: dict = Body(...), runtime: Runtime = Depends(get_runtime)):
    return ok(runtime.settings_service.update(body))


@router.post("/api/settings/rules/reset", tags=["settings"], summary="Restore default detection thresholds")
def reset_rules(runtime: Runtime = Depends(get_runtime)):
    return ok(runtime.settings_service.reset_rules())


@router.post("/api/database/reset", tags=["settings"], summary="Delete all stored data (requires typing RESET)")
async def reset_database(body: DatabaseResetRequest, runtime: Runtime = Depends(get_runtime)):
    if body.confirm != "RESET":
        raise ApiError(422, "CONFIRMATION_REQUIRED", "Type RESET (in capital letters) to confirm the database reset.")
    await runtime.reset_database()
    info = await asyncio.to_thread(runtime.settings_service.database_info)
    return ok({"reset": True, "database": info})
