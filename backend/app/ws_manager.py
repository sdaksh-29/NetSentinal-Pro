"""
NetSentinel Pro — WebSocket connection manager.

* Every message is ``{"type", "seq", "ts", "data"}`` with a per-process
  increasing sequence number so clients can detect gaps / duplicates.
* Each client has its own bounded send queue and sender task, so one slow
  browser can never block broadcasts to the others (it is disconnected and
  will resync from a fresh ``snapshot`` when it reconnects).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime

from fastapi import WebSocket

from .netutils import iso

logger = logging.getLogger("netsentinel.ws")


def _json_default(value):
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return str(value)


class Client:
    __slots__ = ("ws", "queue", "task", "connected_at")

    def __init__(self, ws: WebSocket):
        self.ws = ws
        self.queue: asyncio.Queue[str] = asyncio.Queue(maxsize=2000)
        self.task: asyncio.Task | None = None
        self.connected_at = time.time()


class ConnectionManager:
    def __init__(self):
        self.clients: set[Client] = set()
        self.seq = 0

    @property
    def count(self) -> int:
        return len(self.clients)

    def _encode(self, msg_type: str, data) -> str:
        self.seq += 1
        message = {"type": msg_type, "seq": self.seq, "ts": iso(time.time()), "data": data}
        return json.dumps(message, default=_json_default, separators=(",", ":"))

    async def connect(self, ws: WebSocket) -> Client:
        await ws.accept()
        client = Client(ws)
        client.task = asyncio.create_task(self._sender(client))
        self.clients.add(client)
        logger.info("WebSocket client connected (%d active)", len(self.clients))
        return client

    def send(self, client: Client, msg_type: str, data) -> None:
        text = self._encode(msg_type, data)
        try:
            client.queue.put_nowait(text)
        except asyncio.QueueFull:
            self._drop(client)

    def broadcast(self, msg_type: str, data) -> None:
        if not self.clients:
            self.seq += 1
            return
        text = self._encode(msg_type, data)
        for client in list(self.clients):
            try:
                client.queue.put_nowait(text)
            except asyncio.QueueFull:
                logger.warning("Dropping slow WebSocket client (send queue full)")
                self._drop(client)

    def _drop(self, client: Client) -> None:
        self.clients.discard(client)
        if client.task is not None:
            client.task.cancel()

    async def _sender(self, client: Client) -> None:
        try:
            while True:
                text = await client.queue.get()
                await asyncio.wait_for(client.ws.send_text(text), timeout=10)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.debug("WebSocket sender stopped: %s", exc)
        finally:
            self.clients.discard(client)
            try:
                await client.ws.close()
            except Exception:
                pass

    async def disconnect(self, client: Client) -> None:
        self.clients.discard(client)
        if client.task is not None and not client.task.done():
            client.task.cancel()
            try:
                await client.task
            except (asyncio.CancelledError, Exception):
                pass
        logger.info("WebSocket client disconnected (%d active)", len(self.clients))

    async def close_all(self) -> None:
        for client in list(self.clients):
            await self.disconnect(client)
