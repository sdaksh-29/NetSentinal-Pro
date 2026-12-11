"""Simulation Lab control and the legacy /inject endpoints of the original NetSentinel."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..responses import ApiError, ok
from ..runtime import Runtime
from ..schemas import InjectedEvent, SimulationResetRequest, SimulationStartRequest
from ..simulator import SCENARIOS
from .deps import get_runtime, is_loopback

router = APIRouter()


@router.get("/api/simulation/scenarios", tags=["simulation"], summary="Available demo scenarios")
def scenarios():
    return ok([s.as_dict() for s in SCENARIOS.values()])


@router.get("/api/simulation/status", tags=["simulation"], summary="Simulation status")
def simulation_status(runtime: Runtime = Depends(get_runtime)):
    return ok(runtime.simulation.status())


@router.post("/api/simulation/start", tags=["simulation"], summary="Start a scenario (synthetic events only)")
async def start_simulation(body: SimulationStartRequest, runtime: Runtime = Depends(get_runtime)):
    return ok(await runtime.simulation.start(body))


@router.post("/api/simulation/stop", tags=["simulation"], summary="Stop the simulation and end its session")
async def stop_simulation(runtime: Runtime = Depends(get_runtime)):
    return ok(await runtime.simulation.stop())


@router.post("/api/simulation/reset", tags=["simulation"], summary="Delete all SIMULATION-labelled data")
async def reset_simulation(body: SimulationResetRequest, runtime: Runtime = Depends(get_runtime)):
    if not body.confirm:
        raise ApiError(422, "CONFIRMATION_REQUIRED", "Set confirm=true to delete all simulation data.")
    return ok(await runtime.simulation.reset())


def _require_local(request: Request, runtime: Runtime) -> None:
    if not runtime.settings.allow_remote_inject and not is_loopback(request):
        raise ApiError(403, "FORBIDDEN", "Event injection is only accepted from this computer (localhost).")


@router.post("/inject", tags=["legacy"], summary="Inject one original-format event (localhost only, SIMULATION)")
async def inject_event(event: InjectedEvent, request: Request, runtime: Runtime = Depends(get_runtime)):
    _require_local(request, runtime)
    result = await runtime.inject_legacy([event.model_dump()])
    return {**result, "event_type": event.event_type}


@router.post("/inject/batch", tags=["legacy"], summary="Inject several original-format events (localhost only)")
async def inject_batch(events: list[InjectedEvent], request: Request, runtime: Runtime = Depends(get_runtime)):
    _require_local(request, runtime)
    if len(events) > 5000:
        raise ApiError(422, "VALIDATION_ERROR", "At most 5000 events per batch")
    return await runtime.inject_legacy([e.model_dump() for e in events])
