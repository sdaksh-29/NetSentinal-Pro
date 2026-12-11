"""API integration tests (FastAPI TestClient against a temporary SQLite database)."""

from datetime import date

from conftest import run_scenario, wait_for


def test_health_and_envelope(client):
    body = client.get("/api/health").json()
    assert body["success"] is True
    data = body["data"]
    assert data["status"] == "ok" and data["database"]["status"] == "ok" and data["state"] == "IDLE"
    legacy = client.get("/health").json()
    assert legacy["status"] == "ok" and "clients" in legacy and "active_threats" in legacy


def test_unknown_route_returns_structured_404(client):
    body = client.get("/api/does-not-exist").json()
    assert body == {"success": False, "error": {"code": "NOT_FOUND", "message": "The requested resource was not found", "details": None}}


def test_overview_is_empty_before_any_activity(client):
    data = client.get("/api/dashboard/overview", params={"mode": "LIVE"}).json()["data"]
    assert data["totals"]["packets_analyzed"] == 0 and data["totals"]["alerts_total"] == 0
    assert data["rates"] == {"packets_per_second": 0.0, "throughput_bps": 0.0}


def test_settings_validation_update_and_reset(client):
    payload = client.get("/api/settings").json()["data"]
    assert len(payload["rules"]) == 15 and payload["database"]["counts"]["detection_rules"] == 15
    bad = client.put("/api/settings", json={
        "alerts": {"cooldown_seconds": 1},
        "capture": {"internal_networks": ["not-a-network"]},
        "rules": [{"rule_id": "port_scan.distinct_ports", "params": {"threshold": 0}}],
    })
    assert bad.status_code == 422
    fields = {d["field"] for d in bad.json()["error"]["details"]}
    assert {"alerts.cooldown_seconds", "capture.internal_networks", "rules.port_scan.distinct_ports.params.threshold"} <= fields
    good = client.put("/api/settings", json={
        "ui": {"operator_name": "Lab Operator"},
        "rules": [{"rule_id": "port_scan.distinct_ports", "params": {"threshold": 12}, "base_score": 55}],
    })
    assert good.status_code == 200
    rule = next(r for r in good.json()["data"]["rules"] if r["rule_id"] == "port_scan.distinct_ports")
    assert rule["params"]["threshold"] == 12 and rule["base_score"] == 55
    assert good.json()["data"]["settings"]["ui"]["operator_name"] == "Lab Operator"
    reset = client.post("/api/settings/rules/reset").json()["data"]
    rule = next(r for r in reset["rules"] if r["rule_id"] == "port_scan.distinct_ports")
    assert rule["params"]["threshold"] == 10 and rule["base_score"] == 50


def test_live_monitoring_requires_authorisation_and_handles_missing_privileges(client):
    unauthorised = client.post("/api/monitoring/start", json={"interface": "lo"})
    assert unauthorised.status_code == 422
    assert unauthorised.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    response = client.post("/api/monitoring/start", json={"interface": "lo", "authorized": True})
    if response.status_code == 200:  # running with capture privileges
        assert client.get("/api/monitoring/status").json()["data"]["state"] == "LIVE"
        stopped = client.post("/api/monitoring/stop").json()["data"]
        assert stopped["state"] == "IDLE"
    else:
        error = response.json()["error"]
        assert response.status_code in (403, 404, 503)
        assert error["code"] in ("PERMISSION_DENIED", "CAPTURE_UNAVAILABLE", "INTERFACE_NOT_FOUND")
        if error["code"] != "INTERFACE_NOT_FOUND":
            assert error["details"]["fallback"] == "simulation" and error["details"]["help"]
        status = client.get("/api/monitoring/status").json()["data"]
        assert status["state"] == "IDLE" and status["live"]["active"] is False
    assert client.post("/api/monitoring/stop").status_code == 200  # idempotent


def test_invalid_simulation_requests(client):
    assert client.post("/api/simulation/start", json={"scenario": "hack_the_planet"}).status_code == 422
    assert client.post("/api/simulation/start", json={"scenario": "port_scan", "speed": 50}).status_code == 422
    assert client.post("/api/simulation/reset", json={"confirm": False}).status_code == 422
    scenarios = client.get("/api/simulation/scenarios").json()["data"]
    assert {s["id"] for s in scenarios} == {
        "normal", "port_scan", "brute_force", "suspicious_outbound", "syn_flood", "dns_anomaly", "icmp_anomaly", "mixed",
    }


def test_port_scan_scenario_end_to_end(client):
    result = run_scenario(client, "port_scan")
    assert result["outcome"] == "completed" and "PORT_SCAN" in result["detected"] and result["missing"] == []
    threats = client.get("/api/threats", params={"threat_type": "PORT_SCAN"}).json()
    assert threats["meta"]["total"] >= 1
    alert = threats["data"][0]
    assert alert["mode"] == "SIMULATION" and alert["source_ip"] == "10.0.0.66" and alert["destination_ip"] == "192.168.1.10"
    assert alert["severity"] in ("HIGH", "CRITICAL") and 0 < alert["risk_score"] <= 100
    assert sum(item["points"] for item in alert["score_breakdown"]) == alert["risk_score"]
    assert alert["evidence"]["distinct_ports"] >= 10 and alert["recommended_actions"]
    assert "SIMULATION" in alert["evidence"]["data_source"]
    status = client.get("/api/monitoring/status").json()["data"]
    assert status["state"] == "IDLE"  # background traffic disabled → session completes automatically
    sessions = client.get("/api/sessions", params={"mode": "SIMULATION"}).json()["data"]
    assert sessions[0]["status"] == "COMPLETED" and sessions[0]["alerts_count"] >= 1 and sessions[0]["packets_total"] > 0


def test_simulation_conflicts_and_stop(client):
    assert client.post("/api/simulation/start", json={"scenario": "mixed", "speed": 1}).status_code == 200
    second = client.post("/api/simulation/start", json={"scenario": "port_scan"})
    assert second.status_code == 409 and second.json()["error"]["code"] == "CONFLICT"
    live = client.post("/api/monitoring/start", json={"interface": "lo", "authorized": True})
    assert live.status_code == 409
    stopped = client.post("/api/simulation/stop").json()["data"]
    assert stopped["state"] == "IDLE" and stopped["simulation"]["active"] is False
    assert client.post("/api/simulation/stop").status_code == 200


def test_threat_management_workflow_filters_and_csv(client):
    run_scenario(client, "brute_force")
    listing = client.get("/api/threats", params={"page_size": 100}).json()
    assert listing["meta"]["total"] >= 2
    alert_id = next(a["id"] for a in listing["data"] if a["rule_id"] == "brute_force.auth_failures")

    ack = client.patch(f"/api/threats/{alert_id}", json={"status": "ACKNOWLEDGED", "note": "Investigating with the lab admin"})
    assert ack.status_code == 200 and ack.json()["data"]["status"] == "ACKNOWLEDGED"
    assert ack.json()["data"]["notes"][-1]["action"] == "ACKNOWLEDGED"
    resolved = client.patch(f"/api/threats/{alert_id}", json={"status": "RESOLVED"}).json()["data"]
    assert resolved["status"] == "RESOLVED" and resolved["resolved_at"]
    invalid = client.patch(f"/api/threats/{alert_id}", json={"status": "ACKNOWLEDGED"})
    assert invalid.status_code == 409 and invalid.json()["error"]["code"] == "INVALID_TRANSITION"
    reopened = client.patch(f"/api/threats/{alert_id}", json={"status": "OPEN"}).json()["data"]
    assert reopened["status"] == "OPEN" and reopened["notes"][-1]["action"] == "REOPENED"
    note = client.post(f"/api/threats/{alert_id}/notes", json={"text": "Source blocked at firewall"})
    assert note.status_code == 201
    detail = client.get(f"/api/threats/{alert_id}").json()["data"]
    assert detail["notes_count"] == 4 and detail["notes"][-1]["text"] == "Source blocked at firewall"
    assert client.patch(f"/api/threats/{alert_id}", json={}).status_code == 422
    assert client.get("/api/threats/999999").status_code == 404

    by_ip = client.get("/api/threats", params={"search": "10.0.0.66"}).json()
    assert by_ip["meta"]["total"] >= 1 and all("10.0.0.66" in (a["source_ip"] or "") + (a["destination_ip"] or "") for a in by_ip["data"])
    assert client.get("/api/threats", params={"mode": "LIVE"}).json()["meta"]["total"] == 0
    high = client.get("/api/threats", params={"severity": "HIGH,CRITICAL"}).json()["data"]
    assert all(a["severity"] in ("HIGH", "CRITICAL") for a in high)
    today = date.today().isoformat()
    assert client.get("/api/threats", params={"date_from": today, "date_to": today}).json()["meta"]["total"] >= 1
    assert client.get("/api/threats", params={"date_from": "2001-01-01", "date_to": "2001-01-02"}).json()["meta"]["total"] == 0
    page = client.get("/api/threats", params={"page": 1, "page_size": 1, "sort": "-risk_score"}).json()
    assert len(page["data"]) == 1 and page["meta"]["total_pages"] == page["meta"]["total"]
    assert client.get("/api/threats", params={"severity": "NUCLEAR"}).status_code == 422
    assert client.get("/api/threats", params={"date_from": "yesterday"}).status_code == 422

    csv_response = client.get("/api/export/threats.csv", params={"mode": "SIMULATION"})
    assert csv_response.status_code == 200 and csv_response.headers["content-type"].startswith("text/csv")
    lines = csv_response.text.strip().splitlines()
    assert lines[0].startswith("id,detected_at_utc,mode,threat_type") and len(lines) == listing["meta"]["total"] + 1
    events_csv = client.get("/api/export/events.csv", params={"mode": "SIMULATION"})
    assert events_csv.status_code == 200 and len(events_csv.text.splitlines()) > 10


def test_devices_events_and_analytics(client):
    run_scenario(client, "port_scan")
    devices = client.get("/api/devices", params={"mode": "SIMULATION", "page_size": 100}).json()
    ips = {d["ip"]: d for d in devices["data"]}
    assert "10.0.0.66" in ips and "192.168.1.10" in ips
    target = ips["192.168.1.10"]
    assert target["device_type"] == "server" and target["alert_count"] >= 1 and target["status"] in ("high", "critical", "suspicious")
    assert target["hostname"] == "web-srv-01" and "Simulated" in target["type_basis"]
    detail = client.get(f"/api/devices/{target['id']}").json()["data"]
    assert detail["peers"] and detail["recent_events"] and detail["alerts"]
    flagged = client.get("/api/devices", params={"mode": "SIMULATION", "status": "high,critical"}).json()["data"]
    assert all(d["status"] in ("high", "critical") for d in flagged)
    assert client.get("/api/devices", params={"search": "web-srv"}).json()["meta"]["total"] == 1

    events = client.get("/api/events", params={"mode": "SIMULATION", "protocol": "TCP", "page_size": 5}).json()
    assert events["meta"]["total"] > 0 and all(e["protocol"] == "TCP" for e in events["data"])

    def traffic_ready():
        data = client.get("/api/analytics/traffic", params={"range": "15m", "mode": "SIMULATION"}).json()["data"]
        return data if data["totals"]["packets"] > 0 else None

    traffic = wait_for(traffic_ready, timeout=15)
    assert traffic["has_data"] and traffic["protocol_totals"]["TCP"] > 0 and traffic["series"]
    threats = client.get("/api/analytics/threats", params={"range": "1h"}).json()["data"]
    assert threats["total"] >= 1 and threats["by_type"]["PORT_SCAN"] >= 1 and threats["top_sources"]
    empty = client.get("/api/analytics/traffic", params={"range": "custom", "date_from": "2001-01-01", "date_to": "2001-01-02"}).json()["data"]
    assert empty["has_data"] is False
    assert client.get("/api/analytics/traffic", params={"range": "1y"}).status_code == 422


def test_reports_pdf_and_no_data_case(client):
    run_scenario(client, "port_scan")
    session_id = client.get("/api/sessions").json()["data"][0]["id"]
    report = client.post("/api/reports/generate", json={"report_type": "session", "session_id": session_id})
    assert report.status_code == 201
    data = report.json()["data"]
    assert data["has_data"] is True and data["summary"]["alerts"] >= 1 and data["id"].startswith("NSR-")
    pdf = client.get(data["download_url"])
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")

    daily = client.post("/api/reports/generate", json={"report_type": "daily", "date": date.today().isoformat(), "mode": "SIMULATION"})
    assert daily.status_code == 201 and daily.json()["data"]["has_data"] is True
    empty = client.post("/api/reports/generate", json={"report_type": "custom", "date_from": "2001-01-01", "date_to": "2001-01-03"})
    assert empty.status_code == 201 and empty.json()["data"]["has_data"] is False
    assert client.get(empty.json()["data"]["download_url"]).content.startswith(b"%PDF")

    assert client.post("/api/reports/generate", json={"report_type": "daily"}).status_code == 422
    assert client.post("/api/reports/generate", json={"report_type": "custom", "date_from": "2026-02-02", "date_to": "2026-01-01"}).status_code == 422
    assert client.post("/api/reports/generate", json={"report_type": "session", "session_id": 9999}).status_code == 404
    assert client.get("/api/reports/../../etc/passwd/download").status_code == 404
    assert client.get("/api/reports/NSR-20260101-ABCDEF/download").status_code == 404
    listing = client.get("/api/reports").json()
    assert listing["meta"]["total"] == 3


def test_daily_report_uses_the_operators_local_day(client):
    report = client.post("/api/reports/generate", json={"report_type": "daily", "date": "2026-11-22", "tz_offset_minutes": -330})
    assert report.status_code == 201
    data = report.json()["data"]
    assert data["period_start"] == "2026-11-21T18:30:00.000Z" and data["period_end"] == "2026-11-22T18:30:00.000Z"
    assert "UTC+05:30" in data["title"] and data["has_data"] is False
    assert client.post("/api/reports/generate", json={"report_type": "daily", "date": "2026-11-22", "tz_offset_minutes": 5000}).status_code == 422


def test_legacy_inject_endpoint_from_localhost(client):
    probes = [
        {"event_type": "port_scan_probe", "source_ip": "10.0.0.66", "target_ip": "192.168.1.10", "port": p}
        for p in [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995]
    ]
    response = client.post("/inject/batch", json=probes)
    assert response.status_code == 200 and response.json()["mode"] == "SIMULATION"
    wait_for(lambda: client.get("/api/threats", params={"threat_type": "PORT_SCAN"}).json()["meta"]["total"] >= 1, timeout=10)
    single = client.post("/inject", json={"event_type": "auth_failure", "source_ip": "10.0.0.66", "target_ip": "192.168.1.10", "port": 22})
    assert single.status_code == 200 and single.json()["event_type"] == "auth_failure"
    assert client.post("/api/simulation/stop").json()["data"]["state"] == "IDLE"


def test_database_reset_requires_typed_confirmation(client):
    run_scenario(client, "port_scan")
    assert client.post("/api/database/reset", json={"confirm": "yes"}).status_code == 422
    done = client.post("/api/database/reset", json={"confirm": "RESET"})
    assert done.status_code == 200
    counts = done.json()["data"]["database"]["counts"]
    assert counts["threat_alerts"] == 0 and counts["network_events"] == 0 and counts["detection_rules"] == 15
    assert client.get("/api/threats").json()["meta"]["total"] == 0


def test_simulation_reset_only_removes_simulation_data(client):
    run_scenario(client, "port_scan")
    assert client.post("/api/simulation/reset", json={"confirm": True}).status_code == 200
    assert client.get("/api/threats", params={"mode": "SIMULATION"}).json()["meta"]["total"] == 0
    assert client.get("/api/devices", params={"mode": "SIMULATION"}).json()["meta"]["total"] == 0
