"""Real-time WebSocket endpoint (/ws)."""

from __future__ import annotations

import json
import logging
import re
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..netutils import iso

logger = logging.getLogger("netsentinel.ws")
router = APIRouter()

_LOCAL_ORIGIN = re.compile(r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$", re.IGNORECASE)


def origin_allowed(origin: str | None, allowed: tuple[str, ...]) -> bool:
    """Block cross-site WebSocket hijacking: only local pages (or non-browser clients) may connect."""
    if not origin:
        return True
    return origin in allowed or bool(_LOCAL_ORIGIN.match(origin))


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    runtime = websocket.app.state.runtime
    if not origin_allowed(websocket.headers.get("origin"), runtime.settings.cors_origins):
        await websocket.close(code=1008)
        return
    client = await runtime.ws.connect(websocket)
    try:
        runtime.ws.send(client, "snapshot", await runtime.snapshot())
        while True:
            message = await websocket.receive_text()
            if len(message) > 2048:
                continue
            try:
                data = json.loads(message)
            except ValueError:
                continue
            if isinstance(data, dict) and data.get("type") == "ping":
                runtime.ws.send(client, "pong", {"server_time": iso(time.time())})
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # pragma: no cover - network errors
        logger.debug("WebSocket closed with error: %s", exc)
    finally:
        await runtime.ws.disconnect(client)
