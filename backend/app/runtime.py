"""
NetSentinel Pro — runtime: owns the database, pipelines, live capture,
Simulation Lab and WebSocket broadcasting, and enforces the system state
machine ``IDLE → LIVE | SIMULATION → IDLE`` (live and simulated data are
never mixed).
"""

from __future__ import annotations

import asyncio
import copy
import logging
import random
import time
from datetime import timedelta

from sqlalchemy import delete, func, select, update

from .capture import CaptureError, LiveCapture, _iface_ips, default_gateway, detect_capabilities, resolve_interface
from .config import Settings
from .database import Database
from .events import MODES
from .models import (
    Device,
    InvestigationNote,
    MonitoringSession,
    NetworkEventRecord,
    Report,
    ThreatAlert,
    TrafficSnapshot,
)
from .netutils import iso, utc_now
from .processor import EventProcessor, ModePipeline
from .responses import ApiError
from .schemas import MonitoringStartRequest, SimulationStartRequest
from .services.queries import recent_alerts
from .services.settings_service import SettingsService
from .simulator import (
    SCENARIOS,
    SIM_INTERNAL_NETWORKS,
    NormalTrafficGenerator,
    ScenarioContext,
    legacy_event_to_network_events,
    run_attack_scenario,
    sim_profiles,
)
from .ws_manager import ConnectionManager

logger = logging.getLogger("netsentinel.runtime")


# ═════════════════════════════════════════════════════════════════════════════
# Live capture controller
# ═════════════════════════════════════════════════════════════════════════════
class CaptureController:
    def __init__(self, runtime: "Runtime"):
        self.runtime = runtime
        self.capture = LiveCapture()
        self.active = False
        self.session_id: int | None = None
        self.interface: str | None = None
        self.filter_preset: str | None = None
        self.promiscuous = False
        self.started_at: float | None = None
        self.last_error: str | None = None
        self.stopping = False
        self._capabilities: dict | None = None
        self._capabilities_at = 0.0

    # capabilities ------------------------------------------------------------
    def capabilities(self, refresh: bool = False) -> dict:
        if refresh or self._capabilities is None or time.time() - self._capabilities_at > 30:
            try:
                self._capabilities = detect_capabilities()
            except Exception as exc:  # pragma: no cover - defensive
                logger.exception("Capability detection failed")
                self._capabilities = {
                    "available": False, "reason": f"Capability check failed: {exc}", "help": None,
                    "platform": None, "npcap_installed": None, "privileged": False, "scapy_version": None,
                }
            self._capabilities_at = time.time()
        return copy.deepcopy(self._capabilities)

    def cached_capabilities(self) -> dict:
        if self._capabilities is None:
            return {
                "available": None, "reason": "Checking packet-capture support…", "help": None, "platform": None,
                "npcap_installed": None, "privileged": None, "scapy_version": None,
            }
        return copy.deepcopy(self._capabilities)

    def status(self) -> dict:
        return {
            "active": self.active,
            "interface": self.interface if self.active else None,
            "filter_preset": self.filter_preset if self.active else None,
            "promiscuous": self.promiscuous if self.active else False,
            "session_id": self.session_id if self.active else None,
            "started_at": iso(self.started_at) if self.active else None,
            "packets_captured": self.capture.packets_captured if self.active else 0,
            "packets_dropped": self.capture.dropped + self.runtime.processor.dropped if self.active else 0,
            "last_error": self.last_error,
        }

    # start / stop ------------------------------------------------------------
    async def start(self, req: MonitoringStartRequest) -> dict:
        if not req.authorized:
            raise ApiError(
                422,
                "CONFIRMATION_REQUIRED",
                "Confirm that you are authorised to monitor this network before starting live capture.",
            )
        runtime = self.runtime
        async with runtime.state_lock:
            if runtime.simulation.active:
                raise ApiError(
                    409,
                    "CONFLICT",
                    "A simulation is running. Stop it before starting live monitoring — simulated and live data are never mixed.",
                )
            if self.active:
                raise ApiError(409, "CONFLICT", "Live monitoring is already running.")
            caps = await asyncio.to_thread(self.capabilities, True)
            if not caps.get("available"):
                permission = caps.get("platform") in ("Linux", "Darwin") and not caps.get("privileged")
                code = "PERMISSION_DENIED" if permission else "CAPTURE_UNAVAILABLE"
                raise ApiError(
                    403 if permission else 503,
                    code,
                    caps.get("reason") or "Live packet capture is not available on this computer.",
                    {"help": caps.get("help"), "fallback": "simulation", "capture": caps},
                )
            try:
                iface = await asyncio.to_thread(resolve_interface, req.interface)
            except CaptureError as exc:
                raise ApiError(404 if exc.code == "INTERFACE_NOT_FOUND" else 503, exc.code, exc.message, {"help": exc.help})
            iface_name = getattr(iface, "name", None) or req.interface
            session_id = await runtime.create_session(
                "LIVE", interface=iface_name, filter_preset=req.filter_preset, promiscuous=req.promiscuous
            )
            pipeline = runtime.pipelines["LIVE"]
            pipeline.start_session(session_id)
            gateway = await asyncio.to_thread(default_gateway)
            pipeline.topology.set_local_context(gateway, set(_iface_ips(iface)))
            await asyncio.to_thread(pipeline.load_alert_index)
            try:
                await asyncio.to_thread(self.capture.start, iface, req.filter_preset, req.promiscuous, session_id)
            except CaptureError as exc:
                pipeline.stop_session()
                self.last_error = exc.message
                await runtime.end_session(session_id, "FAILED", exc.message)
                runtime.broadcast_status("monitoring_status")
                raise ApiError(
                    403 if exc.code == "PERMISSION_DENIED" else 503,
                    exc.code,
                    exc.message,
                    {"help": exc.help, "fallback": "simulation"},
                )
            self.active = True
            self.session_id = session_id
            self.interface = iface_name
            self.filter_preset = req.filter_preset
            self.promiscuous = req.promiscuous
            self.started_at = time.time()
            self.last_error = None
            logger.info("Live capture started on %s (session %s)", iface_name, session_id)
        runtime.broadcast_status("monitoring_status")
        return runtime.monitoring_status()

    async def stop(self, reason: str | None = None, failed: bool = False) -> dict:
        runtime = self.runtime
        async with runtime.state_lock:
            if not self.active:
                return runtime.monitoring_status()
            self.stopping = True
            try:
                await asyncio.to_thread(self.capture.stop)
                runtime.processor.submit_many(self.capture.drain(1_000_000))
            finally:
                self.active = False
                self.stopping = False
            pipeline = runtime.pipelines["LIVE"]
            await runtime.finish_pipeline(pipeline)
            pipeline.stop_session()
            if failed:
                self.last_error = reason
            await runtime.end_session(self.session_id, "FAILED" if failed else "STOPPED", reason)
            logger.info("Live capture stopped (session %s)%s", self.session_id, f": {reason}" if reason else "")
        runtime.broadcast_status("monitoring_status")
        runtime.broadcast_mode_state("LIVE")
        return runtime.monitoring_status()

    def drain_tick(self) -> None:
        if not self.active or self.stopping:
            return
        events = self.capture.drain()
        if events:
            self.runtime.processor.submit_many(events)
        if not self.capture.running:
            error = self.capture.error
            message = f"Packet capture stopped unexpectedly: {error}" if error else "Packet capture stopped unexpectedly."
            logger.error(message)
            if not getattr(self, "_stopping", False):
                self._stopping = True

                async def _fail():
                    try:
                        await self.stop(reason=message, failed=True)
                    finally:
                        self._stopping = False

                asyncio.create_task(_fail())


# ═════════════════════════════════════════════════════════════════════════════
# Simulation Lab controller
# ═════════════════════════════════════════════════════════════════════════════
class SimulationController:
    BACKGROUND_TICK = 0.2

    def __init__(self, runtime: "Runtime"):
        self.runtime = runtime
        self.active = False
        self.session_id: int | None = None
        self.speed = 1.0
        self.seed = 42
        self.background = True
        self.scenario: str | None = None
        self.scenario_task: asyncio.Task | None = None
        self.background_task: asyncio.Task | None = None
        self.phase: str | None = None
        self.session_started_at: float | None = None
        self.scenario_started_at: float | None = None
        self.scenario_finished_at: float | None = None
        self.events_generated = 0
        self.alerts_triggered = 0
        self.detected: set[str] = set()
        self.scenarios_run: list[str] = []
        self.last_result: dict | None = None

    @property
    def scenario_running(self) -> bool:
        return self.scenario_task is not None and not self.scenario_task.done()

    def status(self) -> dict:
        info = SCENARIOS.get(self.scenario) if self.scenario else None
        progress = 0.0
        if info is not None:
            if not info.continuous and info.duration_seconds and self.scenario_started_at:
                end = self.scenario_finished_at or time.time()
                progress = 1.0 if self.scenario_finished_at else min(0.99, (end - self.scenario_started_at) * self.speed / info.duration_seconds)
            elif info.continuous:
                progress = 1.0 if self.active else 0.0
        return {
            "active": self.active,
            "session_id": self.session_id if self.active else None,
            "scenario": self.scenario,
            "scenario_name": info.name if info else None,
            "scenario_running": self.scenario_running,
            "phase": self.phase,
            "progress": round(progress, 3),
            "started_at": iso(self.session_started_at) if self.active else None,
            "scenario_started_at": iso(self.scenario_started_at),
            "events_generated": self.events_generated,
            "alerts_triggered": self.alerts_triggered,
            "background_traffic": self.background,
            "speed": self.speed,
            "seed": self.seed,
            "expected_detections": list(info.expected) if info else [],
            "detected": sorted(self.detected),
            "scenarios_run": list(self.scenarios_run),
            "last_result": self.last_result,
        }

    async def start(self, req: SimulationStartRequest) -> dict:
        runtime = self.runtime
        defaults = runtime.settings_service.get("simulation")
        speed = float(req.speed if req.speed is not None else defaults.get("speed", 1.0))
        seed = int(req.seed if req.seed is not None else defaults.get("seed", 42))
        background = req.background_traffic if req.background_traffic is not None else bool(defaults.get("background_traffic", True))
        async with runtime.state_lock:
            if runtime.capture.active:
                raise ApiError(
                    409,
                    "CONFLICT",
                    "Live monitoring is running. Stop it before starting a simulation — simulated and live data are never mixed.",
                )
            if self.scenario_running:
                raise ApiError(
                    409,
                    "CONFLICT",
                    f"Scenario '{SCENARIOS[self.scenario].name}' is still running. Wait for it to finish or press STOP SIMULATION.",
                )
            self.speed, self.seed = speed, seed
            if not self.active:
                await self._start_session(req.scenario, background)
            if req.scenario == "normal":
                self._ensure_background()
                if not self.scenario:
                    self.scenario = "normal"
                    self.phase = "Background traffic"
            else:
                self._launch(req.scenario)
            await runtime.append_session_scenario(self.session_id, req.scenario)
        runtime.broadcast_status("simulation_status")
        return runtime.monitoring_status()

    async def start_for_injection(self) -> None:
        """Legacy /inject: open a simulation session for externally injected events."""
        defaults = self.runtime.settings_service.get("simulation")
        async with self.runtime.state_lock:
            if self.runtime.capture.active:
                raise ApiError(409, "CONFLICT", "Live monitoring is running; simulated events cannot be injected.")
            if not self.active:
                await self._start_session("cli_injection", bool(defaults.get("background_traffic", True)))
                self.scenario = self.scenario or "normal"
                self.phase = "External simulation script (simulate_attack.py)"
                await self.runtime.append_session_scenario(self.session_id, "cli_injection")
        self.runtime.broadcast_status("simulation_status")

    async def _start_session(self, scenario: str, background: bool) -> None:
        runtime = self.runtime
        session_id = await runtime.create_session("SIMULATION", scenario=None)
        pipeline = runtime.pipelines["SIMULATION"]
        pipeline.start_session(session_id)
        pipeline.topology.set_profiles(sim_profiles())
        await asyncio.to_thread(pipeline.load_alert_index)
        self.active = True
        self.session_id = session_id
        self.session_started_at = time.time()
        self.background = bool(background or scenario == "normal")
        self.events_generated = 0
        self.alerts_triggered = 0
        self.detected = set()
        self.scenarios_run = []
        self.scenario = None
        self.scenario_started_at = None
        self.scenario_finished_at = None
        self.phase = None
        if self.background:
            self._ensure_background()
        logger.info("Simulation session %s started", session_id)

    def _ensure_background(self) -> None:
        if self.background_task is None or self.background_task.done():
            self.background = True
            self.background_task = asyncio.create_task(self._background_loop())

    def _launch(self, scenario_id: str) -> None:
        self.scenario = scenario_id
        self.scenario_started_at = time.time()
        self.scenario_finished_at = None
        self.alerts_triggered = 0
        self.detected = set()
        self.phase = "Starting"
        self.scenarios_run.append(scenario_id)
        self.scenario_task = asyncio.create_task(self._run_scenario(scenario_id))

    async def _background_loop(self) -> None:
        generator = NormalTrafficGenerator(random.Random(self.seed + 1))
        try:
            while self.active:
                # background traffic keeps a constant, realistic rate (speed only accelerates attack scenarios)
                self._emit(generator.tick(time.time(), self.BACKGROUND_TICK), "normal")
                await asyncio.sleep(self.BACKGROUND_TICK)
        except asyncio.CancelledError:
            pass

    async def _run_scenario(self, scenario_id: str) -> None:
        info = SCENARIOS[scenario_id]
        ctx = ScenarioContext(random.Random(self.seed), self._emit_async, self._sleep, self._set_phase)
        outcome = "completed"
        try:
            await run_attack_scenario(scenario_id, ctx)
            self._set_phase("Finalising detections")
            await asyncio.sleep(1.5)
        except asyncio.CancelledError:
            outcome = "stopped"
        except Exception:
            logger.exception("Scenario %s failed", scenario_id)
            outcome = "failed"
        self.scenario_finished_at = time.time()
        self.last_result = {
            "scenario": scenario_id,
            "name": info.name,
            "outcome": outcome,
            "expected": list(info.expected),
            "detected": sorted(self.detected),
            "missing": sorted(set(info.expected) - self.detected),
            "alerts_triggered": self.alerts_triggered,
            "events_generated": self.events_generated,
            "finished_at": iso(self.scenario_finished_at),
        }
        self.phase = {"completed": "Completed", "stopped": "Stopped", "failed": "Failed"}[outcome]
        if outcome == "completed":
            logger.info("Scenario %s completed: detected %s", scenario_id, sorted(self.detected))
            self.runtime.broadcast_status("simulation_status")
            if not self.background:
                asyncio.create_task(self.stop(status="COMPLETED"))

    def _emit(self, events, scenario: str | None = None) -> None:
        if not self.active or not events:
            return
        session_id = self.session_id
        for ev in events:
            ev.mode = "SIMULATION"
            ev.session_id = session_id
            ev.scenario = scenario or self.scenario
        self.runtime.processor.submit_many(events)
        self.events_generated += len(events)

    async def _emit_async(self, events) -> None:
        self._emit(events, self.scenario)

    async def _sleep(self, seconds: float) -> None:
        await asyncio.sleep(max(0.0, seconds / max(self.speed, 0.01)))

    def _set_phase(self, name: str) -> None:
        self.phase = name
        self.runtime.broadcast_status("simulation_status")

    def on_alerts(self, created: list[dict], updated: list[dict]) -> None:
        if not self.active or self.scenario_started_at is None:
            return
        for alert in created:
            if alert.get("session_id") == self.session_id:
                self.alerts_triggered += 1
                self.detected.add(alert["threat_type"])
        for alert in updated:
            if alert.get("session_id") == self.session_id:
                self.detected.add(alert["threat_type"])

    async def stop(self, status: str = "STOPPED") -> dict:
        runtime = self.runtime
        async with runtime.state_lock:
            if not self.active:
                return runtime.monitoring_status()
            current = asyncio.current_task()
            for task in (self.scenario_task, self.background_task):
                if task is not None and task is not current and not task.done():
                    task.cancel()
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass
            self.active = False
            pipeline = runtime.pipelines["SIMULATION"]
            await runtime.finish_pipeline(pipeline)
            pipeline.stop_session()
            await runtime.end_session(self.session_id, status)
            if self.phase not in ("Completed", "Failed"):
                self.phase = "Stopped"
            logger.info("Simulation session %s ended (%s)", self.session_id, status)
        runtime.broadcast_status("simulation_status")
        runtime.broadcast_mode_state("SIMULATION")
        return runtime.monitoring_status()

    async def reset(self) -> dict:
        runtime = self.runtime
        async with runtime.state_lock:
            if self.active:
                raise ApiError(409, "CONFLICT", "Stop the simulation before resetting simulation data.")
            await asyncio.to_thread(runtime.delete_data, "SIMULATION")
            runtime.pipelines["SIMULATION"].clear_state()
            self.scenario = None
            self.phase = None
            self.last_result = None
            self.events_generated = 0
            self.alerts_triggered = 0
            self.detected = set()
            self.scenarios_run = []
            self.scenario_started_at = self.scenario_finished_at = None
        runtime.ws.broadcast("data_reset", {"scope": "SIMULATION"})
        runtime.broadcast_mode_state("SIMULATION")
        runtime.broadcast_status("simulation_status")
        return runtime.monitoring_status()


# ═════════════════════════════════════════════════════════════════════════════
# Runtime
# ═════════════════════════════════════════════════════════════════════════════
class Runtime:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.db = Database(settings.db_path)
        self.ws = ConnectionManager()
        self.settings_service = SettingsService(self.db, settings)
        self.started_at = time.time()
        self.state_lock = asyncio.Lock()
        self.pipelines: dict[str, ModePipeline] = {}
        self.processor = EventProcessor(self)
        self.capture = CaptureController(self)
        self.simulation = SimulationController(self)
        self._tasks: list[asyncio.Task] = []
        self.schema_version = 0

    # ── lifecycle ──────────────────────────────────────────────────────
    async def startup(self) -> None:
        self.settings.reports_dir.mkdir(parents=True, exist_ok=True)
        self.schema_version = self.db.init_schema()
        self.settings_service.load()
        self.settings_service.listeners.append(self._on_settings_changed)
        self._recover_sessions()
        self.pipelines = {mode: ModePipeline(mode, self) for mode in MODES}
        for pipeline in self.pipelines.values():
            await asyncio.to_thread(pipeline.load_alert_index)
        if self.settings.enable_background_tasks:
            self._tasks = [
                asyncio.create_task(self.processor.run(), name="processor"),
                asyncio.create_task(self._broadcast_loop(), name="broadcaster"),
                asyncio.create_task(self._capture_loop(), name="capture-drain"),
                asyncio.create_task(self._retention_loop(), name="retention"),
            ]
            asyncio.create_task(asyncio.to_thread(self.capture.capabilities, True))
            if self.settings_service.get("simulation").get("autostart_normal"):
                try:
                    await self.simulation.start(SimulationStartRequest(scenario="normal"))
                except ApiError as exc:  # pragma: no cover
                    logger.warning("Auto-start of normal simulation failed: %s", exc.message)
        logger.info("NetSentinel Pro runtime started (schema v%s, db=%s)", self.schema_version, self.db.path)

    async def shutdown(self) -> None:
        logger.info("Shutting down NetSentinel Pro runtime…")
        try:
            if self.capture.active:
                await asyncio.wait_for(self.capture.stop(reason="Backend shutdown"), timeout=10)
        except Exception:
            logger.exception("Error while stopping capture")
        try:
            if self.simulation.active:
                await asyncio.wait_for(self.simulation.stop(status="STOPPED"), timeout=10)
        except Exception:
            logger.exception("Error while stopping simulation")
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        await self.ws.close_all()
        self.db.dispose()
        logger.info("Shutdown complete")

    def _recover_sessions(self) -> None:
        with self.db.session() as db:
            result = db.execute(
                update(MonitoringSession)
                .where(MonitoringSession.status == "RUNNING")
                .values(status="STOPPED", ended_at=utc_now(), error_message="Session closed automatically: the backend was restarted.")
            )
            if result.rowcount:
                logger.info("Closed %d session(s) left running by a previous backend process", result.rowcount)

    # ── state ──────────────────────────────────────────────────────────
    @property
    def state(self) -> str:
        if self.capture.active:
            return "LIVE"
        if self.simulation.active:
            return "SIMULATION"
        return "IDLE"

    def internal_networks_for(self, mode: str) -> list[str]:
        if mode == "SIMULATION":
            return list(SIM_INTERNAL_NETWORKS)
        return list(self.settings_service.get("capture").get("internal_networks") or [])

    def monitoring_status(self) -> dict:
        return {
            "state": self.state,
            "live": self.capture.status(),
            "simulation": self.simulation.status(),
            "capture": self.capture.cached_capabilities(),
        }

    def default_view_mode(self) -> str:
        if self.state != "IDLE":
            return self.state
        with self.db.session() as db:
            mode = db.scalar(select(MonitoringSession.mode).order_by(MonitoringSession.started_at.desc()).limit(1))
        return mode or "SIMULATION"

    def broadcast_status(self, msg_type: str = "monitoring_status") -> None:
        self.ws.broadcast(msg_type, self.monitoring_status())

    def broadcast_mode_state(self, mode: str) -> None:
        pipeline = self.pipelines.get(mode)
        if pipeline is None:
            return
        self.ws.broadcast("stats", pipeline.stats.to_dict(include_series=False))
        self.ws.broadcast("topology", pipeline.build_topology())

    # ── sessions ───────────────────────────────────────────────────────
    async def create_session(self, mode: str, **fields) -> int:
        operator = self.settings_service.get("ui").get("operator_name")

        def _create() -> int:
            with self.db.session() as db:
                session = MonitoringSession(mode=mode, status="RUNNING", operator=operator, started_at=utc_now(), **fields)
                db.add(session)
                db.flush()
                return session.id

        return await asyncio.to_thread(_create)

    async def append_session_scenario(self, session_id: int | None, scenario: str) -> None:
        if session_id is None:
            return

        def _append() -> None:
            with self.db.session() as db:
                session = db.get(MonitoringSession, session_id)
                if session is None:
                    return
                items = [s for s in (session.scenario or "").split(",") if s]
                items.append(scenario)
                session.scenario = ",".join(items)[:255]

        await asyncio.to_thread(_append)

    async def end_session(self, session_id: int | None, status: str, error: str | None = None) -> None:
        if session_id is None:
            return
        mode = None
        for pipeline in self.pipelines.values():
            if pipeline.session_id == session_id:
                mode = pipeline.mode
        stats = self.pipelines[mode].stats if mode else None

        def _end() -> None:
            with self.db.session() as db:
                session = db.get(MonitoringSession, session_id)
                if session is None:
                    return
                session.status = status
                session.ended_at = utc_now()
                if error:
                    session.error_message = error[:2000]
                if stats is not None:
                    session.packets_total = stats.packets_total
                    session.bytes_total = stats.bytes_total
                    session.events_stored = stats.events_stored

        await asyncio.to_thread(_end)

    async def finish_pipeline(self, pipeline: ModePipeline, timeout: float = 3.0) -> None:
        """Let queued events of an ending session be processed, then flush everything."""
        deadline = time.monotonic() + timeout
        while not self.processor.queue.empty() and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        if self.settings.enable_background_tasks:
            future = self.processor.request_flush(pipeline.mode)
            try:
                await asyncio.wait_for(future, timeout=timeout)
            except asyncio.TimeoutError:  # pragma: no cover
                logger.warning("Timed out waiting for the final %s flush", pipeline.mode)

    # ── events from the processor / API ────────────────────────────────
    def on_alerts(self, mode: str, created: list[dict], updated: list[dict]) -> None:
        if mode == "SIMULATION":
            self.simulation.on_alerts(created, updated)

    def on_alert_status_changed(self, mode: str, alert_id: int, status: str) -> None:
        pipeline = self.pipelines.get(mode)
        if pipeline is not None:
            pipeline.alerts.set_status(alert_id, status)

    def _on_settings_changed(self) -> None:
        rules = self.settings_service.rule_configs()
        for mode, pipeline in self.pipelines.items():
            pipeline.engine.update_rules(rules)
            if mode == "LIVE":
                pipeline.classifier.set_networks(self.internal_networks_for("LIVE"))

    async def inject_legacy(self, events: list[dict]) -> dict:
        if self.capture.active:
            raise ApiError(409, "CONFLICT", "Live monitoring is running; simulated events cannot be injected.")
        if not self.simulation.active:
            await self.simulation.start_for_injection()
        count = 0
        for event in events:
            converted = legacy_event_to_network_events(event, mode="SIMULATION", session_id=self.simulation.session_id)
            self.simulation._emit(converted, "cli_injection")
            count += 1
        return {"status": "queued", "count": count, "mode": "SIMULATION", "session_id": self.simulation.session_id}

    # ── snapshot for new WebSocket clients ─────────────────────────────
    async def snapshot(self) -> dict:
        alerts = await asyncio.to_thread(self._recent_alerts)
        view_mode = await asyncio.to_thread(self.default_view_mode)
        stats = {
            mode: (p.stats.to_dict(include_series=True) if p.stats.session_id is not None else None)
            for mode, p in self.pipelines.items()
        }
        topology = {mode: p.build_topology() for mode, p in self.pipelines.items()}
        packets = sorted(
            [pkt for p in self.pipelines.values() for pkt in p.recent_packets], key=lambda pkt: pkt["ts"] or ""
        )[-50:]
        return {
            "status": self.monitoring_status(),
            "view_mode": view_mode,
            "stats": stats,
            "topology": topology,
            "recent_alerts": alerts,
            "recent_packets": packets,
            "server": {
                "version": self.settings.version,
                "started_at": iso(self.started_at),
                "uptime_seconds": int(time.time() - self.started_at),
            },
        }

    def _recent_alerts(self, limit: int = 20) -> list[dict]:
        with self.db.session() as db:
            return recent_alerts(db, limit)

    # ── data management ────────────────────────────────────────────────
    def delete_data(self, mode: str | None) -> None:
        """Delete stored data for one mode (or everything when ``mode`` is None). Settings/rules are kept."""
        with self.db.session() as db:
            report_query = select(Report)
            if mode:
                report_query = report_query.where(Report.mode == mode)
            for report in db.scalars(report_query):
                path = (self.settings.reports_dir / report.file_name).resolve()
                if path.parent == self.settings.reports_dir.resolve() and path.exists():
                    path.unlink()
            for model in (ThreatAlert, NetworkEventRecord, TrafficSnapshot, Device, Report, MonitoringSession):
                statement = delete(model)
                if mode:
                    statement = statement.where(model.mode == mode)
                db.execute(statement)
            if not mode:
                db.execute(delete(InvestigationNote))
        with self.db.engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")

    async def reset_database(self) -> None:
        async with self.state_lock:
            if self.state != "IDLE":
                raise ApiError(409, "CONFLICT", "Stop live monitoring and the simulation before resetting the database.")
            await asyncio.to_thread(self.delete_data, None)
            for pipeline in self.pipelines.values():
                pipeline.clear_state()
            self.simulation.last_result = None
            self.simulation.scenario = None
            self.simulation.phase = None
        self.ws.broadcast("data_reset", {"scope": "all"})
        for mode in self.pipelines:
            self.broadcast_mode_state(mode)
        self.broadcast_status("monitoring_status")

    def run_retention(self) -> dict:
        retention = self.settings_service.get("retention")
        now = utc_now()
        event_cutoff = now - timedelta(days=int(retention["event_retention_days"]))
        alert_cutoff = now - timedelta(days=int(retention["alert_retention_days"]))
        removed = {}
        with self.db.session() as db:
            removed["events"] = db.execute(delete(NetworkEventRecord).where(NetworkEventRecord.timestamp < event_cutoff)).rowcount
            removed["snapshots"] = db.execute(delete(TrafficSnapshot).where(TrafficSnapshot.bucket_start < event_cutoff)).rowcount
            removed["alerts"] = db.execute(delete(ThreatAlert).where(ThreatAlert.detected_at < alert_cutoff)).rowcount
            total = int(db.scalar(select(func.count()).select_from(NetworkEventRecord)) or 0)
            excess = total - int(retention["max_events"])
            if excess > 0:
                oldest = select(NetworkEventRecord.id).order_by(NetworkEventRecord.id).limit(excess).scalar_subquery()
                removed["events_over_limit"] = db.execute(
                    delete(NetworkEventRecord).where(NetworkEventRecord.id.in_(oldest))
                ).rowcount
        if any(removed.values()):
            logger.info("Retention cleanup removed %s", removed)
        return removed

    # ── background loops ───────────────────────────────────────────────
    async def _broadcast_loop(self) -> None:
        tick = 0
        while True:
            await asyncio.sleep(0.5)
            tick += 1
            try:
                for mode, pipeline in self.pipelines.items():
                    if not pipeline.active:
                        continue
                    if pipeline.packet_buffer:
                        items = list(pipeline.packet_buffer)
                        pipeline.packet_buffer.clear()
                        self.ws.broadcast("packets", {"mode": mode, "items": items})
                    if tick % 2 == 0:
                        self.ws.broadcast("stats", pipeline.stats.to_dict(include_series=False))
                    if tick % 4 == 0:
                        self.ws.broadcast("topology", pipeline.build_topology())
                if self.simulation.active and tick % 2 == 0:
                    self.broadcast_status("simulation_status")
                if self.capture.active and tick % 10 == 0:
                    self.broadcast_status("monitoring_status")
                if tick % 20 == 0:
                    self.ws.broadcast("heartbeat", {"uptime_seconds": int(time.time() - self.started_at), "clients": self.ws.count})
            except Exception:  # pragma: no cover - defensive
                logger.exception("Broadcast loop error")

    async def _capture_loop(self) -> None:
        while True:
            await asyncio.sleep(0.1)
            try:
                self.capture.drain_tick()
            except Exception:  # pragma: no cover - defensive
                logger.exception("Capture drain error")

    async def _retention_loop(self) -> None:
        await asyncio.sleep(30)
        while True:
            try:
                await asyncio.to_thread(self.run_retention)
            except Exception:  # pragma: no cover
                logger.exception("Retention cleanup failed")
            await asyncio.sleep(3600)
