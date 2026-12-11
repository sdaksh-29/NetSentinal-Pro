"""WebSocket and persistence tests."""

import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.main import create_app
from conftest import make_settings, run_scenario


def receive_until(ws, predicate, timeout=30.0):
    deadline = time.time() + timeout
    seen = []
    while time.time() < deadline:
        message = ws.receive_json()
        seen.append(message["type"])
        if predicate(message):
            return message, seen
    raise AssertionError(f"expected message not received; saw {seen[-20:]}")


def test_websocket_snapshot_sequence_and_live_alerts(client):
    with client.websocket_connect("/ws") as ws:
        snapshot = ws.receive_json()
        assert snapshot["type"] == "snapshot" and isinstance(snapshot["seq"], int)
        assert set(snapshot["data"]) >= {"status", "stats", "topology", "recent_alerts", "recent_packets", "server"}
        ws.send_json({"type": "ping"})
        pong, _ = receive_until(ws, lambda m: m["type"] == "pong", timeout=5)
        assert pong["seq"] > snapshot["seq"]
        assert client.post("/api/simulation/start", json={"scenario": "port_scan", "speed": 5}).status_code == 200
        alert, seen = receive_until(ws, lambda m: m["type"] == "alert")
        assert alert["data"]["mode"] == "SIMULATION" and alert["data"]["threat_type"] == "PORT_SCAN"
        assert "simulation_status" in seen
        topo, _ = receive_until(ws, lambda m: m["type"] == "topology" and m["data"]["mode"] == "SIMULATION")
        assert any(n["ip"] == "10.0.0.66" for n in topo["data"]["nodes"])
        stats, _ = receive_until(ws, lambda m: m["type"] == "stats")
        assert stats["data"]["packets_total"] > 0 and "point" in stats["data"]
    client.post("/api/simulation/stop")


def test_websocket_rejects_foreign_origins(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "http://evil.example"}) as ws:
            ws.receive_json()
    with client.websocket_connect("/ws", headers={"origin": "http://127.0.0.1:5173"}) as ws:
        assert ws.receive_json()["type"] == "snapshot"


def test_malformed_websocket_messages_are_ignored(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        ws.send_text("{not json")
        ws.send_text("x" * 5000)
        ws.send_json({"type": "ping"})
        message, _ = receive_until(ws, lambda m: m["type"] == "pong", timeout=5)
        assert message["type"] == "pong"


def test_threat_history_persists_after_restart(tmp_path):
    settings = make_settings(tmp_path)
    with TestClient(create_app(settings)) as first:
        run_scenario(first, "port_scan")
        alerts_before = first.get("/api/threats").json()["meta"]["total"]
        alert_id = first.get("/api/threats").json()["data"][0]["id"]
        first.patch(f"/api/threats/{alert_id}", json={"status": "ACKNOWLEDGED", "note": "persist me"})
        first.put("/api/settings", json={"alerts": {"cooldown_seconds": 120}})
    assert alerts_before >= 1
    with TestClient(create_app(settings)) as second:
        threats = second.get("/api/threats").json()
        assert threats["meta"]["total"] == alerts_before
        detail = second.get(f"/api/threats/{alert_id}").json()["data"]
        assert detail["status"] == "ACKNOWLEDGED" and detail["notes"][-1]["text"] == "persist me"
        assert second.get("/api/settings").json()["data"]["settings"]["alerts"]["cooldown_seconds"] == 120
        sessions = second.get("/api/sessions").json()["data"]
        assert sessions and sessions[0]["status"] in ("COMPLETED", "STOPPED")
        overview = second.get("/api/dashboard/overview", params={"mode": "SIMULATION"}).json()["data"]
        assert overview["totals"]["alerts_total"] == alerts_before and overview["totals"]["packets_analyzed"] > 0
