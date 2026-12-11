"""Network interfaces and live monitoring control."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends

from ..capture import list_interfaces
from ..responses import ok
from ..runtime import Runtime
from ..schemas import MonitoringStartRequest
from .deps import get_runtime

router = APIRouter(tags=["monitoring"])


@router.get("/api/network/interfaces", summary="Network interfaces available for passive capture")
async def interfaces(runtime: Runtime = Depends(get_runtime)):
    capabilities = await asyncio.to_thread(runtime.capture.capabilities)
    listing = await asyncio.to_thread(list_interfaces)
    return ok({"capture": capabilities, **listing})


@router.post("/api/monitoring/start", summary="Start passive live capture on an interface")
async def start_monitoring(body: MonitoringStartRequest, runtime: Runtime = Depends(get_runtime)):
    return ok(await runtime.capture.start(body))


@router.post("/api/monitoring/stop", summary="Stop live capture (idempotent)")
async def stop_monitoring(runtime: Runtime = Depends(get_runtime)):
    return ok(await runtime.capture.stop())


@router.get("/api/monitoring/status", summary="Current system state, live capture and simulation status")
async def monitoring_status(runtime: Runtime = Depends(get_runtime)):
    return ok(runtime.monitoring_status())
