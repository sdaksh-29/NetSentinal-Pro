"""
NetSentinel Pro — Backend Server
================================

FastAPI application: REST API (``/api/*``), real-time WebSocket (``/ws``),
legacy endpoints of the original NetSentinel (``/health``, ``/inject``) and —
when the frontend has been built — the dashboard itself at ``/``.

Run (development, localhost only)::

    python run.py
    # or
    uvicorn app.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from .api import analytics, inventory, monitoring, reports, simulation, system, threats, websocket
from .config import Settings, load_settings
from .logging_setup import setup_logging
from .responses import error_body, install_exception_handlers
from .runtime import Runtime

logger = logging.getLogger("netsentinel")

DESCRIPTION = """
Advanced Real-Time Network Intrusion Detection, Threat Intelligence and 3D Network
Visualization Platform.

* **LIVE** mode — passive, metadata-only packet capture (Scapy / Npcap).
* **SIMULATION** mode — reproducible synthetic scenarios processed by the same detection engine.

Risk scores are transparent, rule-based scores (0-100), not machine-learning probabilities.
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    setup_logging(settings)
    runtime = Runtime(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await runtime.startup()
        if settings.host not in ("127.0.0.1", "localhost", "::1"):
            logger.warning("Backend is configured to listen on %s — it may be reachable from other computers.", settings.host)
        yield
        await runtime.shutdown()

    app = FastAPI(
        title="NetSentinel Pro API",
        version=settings.version,
        description=DESCRIPTION,
        lifespan=lifespan,
    )
    app.state.runtime = runtime
    app.state.settings = settings

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    install_exception_handlers(app)
    for module in (system, monitoring, simulation, threats, inventory, analytics, reports, websocket):
        app.include_router(module.router)

    _mount_frontend(app, settings)
    return app


def _mount_frontend(app: FastAPI, settings: Settings) -> None:
    """Serve the built dashboard (frontend/dist) with SPA fallback, if it exists."""
    dist = settings.frontend_dist
    index = dist / "index.html"
    if not settings.serve_frontend or not index.is_file():
        @app.get("/", include_in_schema=False)
        def root():
            return {
                "name": settings.app_name,
                "version": settings.version,
                "message": "Backend is running. Open the dashboard at http://127.0.0.1:5173 (npm run dev) "
                "or build the frontend (npm run build) to serve it from this port.",
                "docs": "/docs",
            }

        return
    root_dir = dist.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith(("api/", "ws", "inject", "health", "docs", "openapi.json", "redoc")):
            return JSONResponse(status_code=404, content=error_body("NOT_FOUND", "The requested resource was not found"))
        candidate = (root_dir / full_path).resolve() if full_path else index
        if full_path and candidate.is_file() and root_dir in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)


def __getattr__(name: str):
    """``uvicorn app.main:app`` — the module-level app is created lazily (keeps tests side-effect free)."""
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
