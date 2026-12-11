# NetSentinel Pro — API Reference (v2)

Base URL (development): `http://127.0.0.1:8000`. The Vite dev server proxies `/api`, `/ws`, `/health`, `/inject` to the backend, so the frontend uses **relative URLs** by default.

## Conventions

* JSON everywhere. Timestamps are ISO-8601 **UTC** strings ending in `Z`, e.g. `"2026-11-22T13:45:00.123Z"`.
* **Modes:** `"LIVE"` (real passive capture) and `"SIMULATION"` (synthetic events). **System state:** `"IDLE" | "LIVE" | "SIMULATION"` (mutually exclusive).
* **Severity:** `"LOW" | "MEDIUM" | "HIGH" | "CRITICAL"`. **Alert status:** `"OPEN" | "ACKNOWLEDGED" | "RESOLVED"`.
* **Threat types:** `"PORT_SCAN" | "BRUTE_FORCE" | "SUSPICIOUS_OUTBOUND" | "SYN_FLOOD" | "ICMP_ANOMALY" | "DNS_ANOMALY"`.
* **Device types:** `"router" | "gateway" | "server" | "client" | "unknown"`. **Device status:** `"normal" | "suspicious" | "high" | "critical" | "inactive"` (colours: green, yellow, orange, red, grey).
* Success envelope: `{"success": true, "data": <payload>, "meta": {...}}` (`meta` only for paginated lists: `{"page":1,"page_size":25,"total":120,"total_pages":5}`).
* Error envelope (with proper HTTP status 400/403/404/409/422/500/503):
  `{"success": false, "error": {"code": "VALIDATION_ERROR", "message": "Human readable", "details": [...] }}`
  Error codes: `VALIDATION_ERROR`, `NOT_FOUND`, `CONFLICT`, `CAPTURE_UNAVAILABLE`, `PERMISSION_DENIED`, `INTERFACE_NOT_FOUND`, `INVALID_TRANSITION`, `CONFIRMATION_REQUIRED`, `FORBIDDEN`, `INTERNAL_ERROR`.
* Pagination query params: `page` (≥1, default 1), `page_size` (1-200, default 25).
* Mode filter query param `mode`: `LIVE | SIMULATION | ALL` (default `ALL` for history endpoints; for live views the frontend passes the mode it is displaying).

---

## Health & overview

### `GET /api/health`
```json
{"success": true, "data": {
  "status": "ok",                       // "ok" | "degraded"
  "version": "2.0.0",
  "started_at": "2026-11-22T13:00:00Z",
  "uptime_seconds": 3600,
  "state": "IDLE",                      // IDLE | LIVE | SIMULATION
  "database": {"status": "ok", "path": "data/netsentinel.db", "size_bytes": 81920, "message": null},
  "capture": {"available": false, "reason": "Packet capture requires administrator/root privileges or Npcap.",
              "platform": "Windows", "npcap_installed": true, "privileged": false, "scapy_version": "2.6.1"},
  "websocket_clients": 1
}}
```
Legacy `GET /health` returns the same `data` object without the envelope.

### `GET /api/dashboard/overview?mode=SIMULATION`
`mode` = `LIVE | SIMULATION` (default: active mode, else the mode of the most recent session, else `LIVE`).
```json
{"success": true, "data": {
  "mode": "SIMULATION", "state": "SIMULATION",
  "totals": {"packets_analyzed": 12840, "bytes_analyzed": 9876543, "events_stored": 4321,
             "alerts_total": 14, "active_threats": 9, "critical_threats": 2, "devices_monitored": 13},
  "rates": {"packets_per_second": 21.4, "throughput_bps": 182400.0},   // current, 0 when idle
  "session": { /* MonitoringSession or null */ },
  "recent_alerts": [ /* up to 5 Alert objects */ ]
}}
```
`active_threats` = alerts with status OPEN or ACKNOWLEDGED; `critical_threats` = active alerts with severity CRITICAL. All values come from the database + current in-memory counters.

---

## Network interfaces & live monitoring

### `GET /api/network/interfaces`
```json
{"success": true, "data": {
  "capture": { /* same object as health.capture */ },
  "default_interface": "Wi-Fi",
  "interfaces": [
    {"name": "Wi-Fi", "description": "Intel(R) Wi-Fi 6 AX201", "ips": ["192.168.1.7"], "is_default": true, "is_loopback": false},
    {"name": "Npcap Loopback Adapter", "description": "Adapter for loopback traffic capture", "ips": ["127.0.0.1"], "is_default": false, "is_loopback": true}
  ]
}}
```

### `POST /api/monitoring/start`
Body:
```json
{"interface": "Wi-Fi", "filter_preset": "all", "promiscuous": false, "authorized": true}
```
* `filter_preset`: `"all"` (default) `| "ip" | "tcp" | "udp" | "dns" | "icmp"` (no free-form BPF strings).
* `authorized` **must be `true`** — operator confirms they are authorised to monitor this network (else 422 `CONFIRMATION_REQUIRED`).
* Interfaces response also contains `"source": "scapy" | "os"` (OS fallback when the capture library cannot enumerate interfaces, e.g. without privileges).
* Responses: `200` `{data: MonitoringStatus}` · `409 CONFLICT` (simulation running / already capturing) · `503 CAPTURE_UNAVAILABLE` or `403 PERMISSION_DENIED` (with `details.help` and `details.fallback = "simulation"`) · `404 INTERFACE_NOT_FOUND`.

### `POST /api/monitoring/stop` → `{data: MonitoringStatus}` (idempotent).

### `GET /api/monitoring/status` → `{data: MonitoringStatus}`
```json
{
  "state": "LIVE",
  "live": {"active": true, "interface": "Wi-Fi", "filter_preset": "ip", "promiscuous": false,
           "session_id": 7, "started_at": "...", "packets_captured": 5120, "packets_dropped": 0,
           "last_error": null},
  "simulation": {"active": false, "session_id": null, "scenario": null, "scenario_name": null,
                 "scenario_running": false, "phase": null, "progress": 0.0, "started_at": null,
                 "scenario_started_at": null, "events_generated": 0, "alerts_triggered": 0,
                 "background_traffic": true, "speed": 1.0, "seed": 42, "expected_detections": [],
                 "detected": [], "scenarios_run": [],
                 "last_result": {"scenario": "port_scan", "name": "Port scan pattern", "outcome": "completed",
                                 "expected": ["PORT_SCAN"], "detected": ["PORT_SCAN"], "missing": [],
                                 "alerts_triggered": 1, "events_generated": 512, "finished_at": "..."}},
  "capture": { /* capture capability object */ }
}
```

---

## Traffic statistics (in-memory, real time)

### `GET /api/traffic/statistics?mode=LIVE`
```json
{"success": true, "data": {
  "mode": "LIVE", "active": true, "session_id": 7,
  "packets_total": 5120, "bytes_total": 4823311,
  "packets_per_second": 35.2, "throughput_bps": 220480.0,
  "protocols": {"TCP": 3900, "UDP": 900, "ICMP": 20, "DNS": 280, "OTHER": 20},
  "inbound_bytes": 3900000, "outbound_bytes": 800000, "internal_bytes": 123311,
  "active_connections": 42,
  "top_sources": [{"ip": "192.168.1.7", "packets": 2000, "bytes": 800000}],
  "top_destinations": [{"ip": "142.250.183.14", "packets": 900, "bytes": 2100000}],
  "series": [{"t": "2026-11-22T13:45:01Z", "packets": 35, "bytes": 22048, "tcp": 30, "udp": 4, "icmp": 0, "dns": 1, "other": 0, "inbound_bytes": 18000, "outbound_bytes": 4048}]
}}
```
`series` = last 120 one-second points. Protocol `DNS` counts DNS packets (they are not double-counted under UDP).

---

## Devices

### `GET /api/devices?mode=&search=&status=&device_type=&sort=-last_seen&page=&page_size=`
`sort`: `last_seen | -last_seen | ip | -ip | total_events | -total_events | first_seen | -first_seen`.
Device object:
```json
{"id": 12, "mode": "SIMULATION", "ip": "192.168.1.10", "hostname": "web-srv-01",
 "device_type": "server", "type_basis": "Simulated device role: Web Server",
 "is_internal": true, "first_seen": "...", "last_seen": "...",
 "packets_sent": 120, "packets_received": 950, "bytes_sent": 80000, "bytes_received": 120000,
 "total_events": 300, "status": "critical", "alert_count": 3, "open_alert_count": 2}
```
`hostname` is only set for simulated devices (from the simulation profile) — live devices are identified by IP only; MAC/identity is never claimed.

### `GET /api/devices/{id}`
`data` = Device + `{"peers": [{"ip": "10.0.0.66", "direction": "inbound", "events": 40, "bytes": 2400}], "recent_events": [Event...20], "alerts": [Alert...20], "activity": [{"t": "...", "events": 12}]}` — peer counts are *stored events* (connection attempts, DNS queries, ICMP…), not raw packets; `direction` is `inbound | outbound | both`.

### `GET /api/events?mode=&session_id=&ip=&protocol=&date_from=&date_to=&page=&page_size=`
Event object:
```json
{"id": 991, "mode": "LIVE", "session_id": 7, "timestamp": "...", "kind": "packet",
 "protocol": "TCP", "src_ip": "192.168.1.7", "src_port": 51544, "dst_ip": "142.250.183.14", "dst_port": 443,
 "size": 74, "tcp_flags": "S", "dns_query": null, "info": "TCP SYN 192.168.1.7:51544 → 142.250.183.14:443"}
```

### `GET /api/sessions?mode=&page=&page_size=` → paginated MonitoringSession objects
```json
{"id": 7, "mode": "LIVE", "status": "RUNNING", "interface": "Wi-Fi", "filter_preset": "ip",
 "scenario": null, "started_at": "...", "ended_at": null, "packets_total": 5120, "bytes_total": 4823311,
 "events_stored": 800, "alerts_count": 2, "error_message": null}
```
`status`: `RUNNING | COMPLETED | STOPPED | FAILED`.

---

## Threats (alerts)

### `GET /api/threats?mode=&severity=&threat_type=&status=&search=&date_from=&date_to=&session_id=&sort=-detected_at&page=&page_size=`
* `severity`, `threat_type`, `status` accept comma-separated lists (e.g. `severity=HIGH,CRITICAL`).
* `search` matches source or destination IP (substring).
* `date_from` / `date_to` accept `YYYY-MM-DD` or ISO datetime.
* `sort`: `-detected_at` (default) | `detected_at` | `-risk_score` | `risk_score` | `-last_seen`.

Alert object:
```json
{"id": 42, "mode": "SIMULATION", "session_id": 3,
 "threat_type": "PORT_SCAN", "rule_id": "port_scan.distinct_ports", "rule_name": "Port scan (distinct ports)",
 "title": "Port scan pattern detected",
 "description": "10.0.0.66 attempted connections to 17 distinct ports on 192.168.1.10 within 5.0 s.",
 "source_ip": "10.0.0.66", "destination_ip": "192.168.1.10",
 "severity": "HIGH", "risk_score": 70,
 "score_breakdown": [{"factor": "Base score for rule", "points": 50},
                     {"factor": "Intensity: 17 vs threshold 10 (1.7x)", "points": 0},
                     {"factor": "Source is outside the monitored network", "points": 10},
                     {"factor": "Target is a server/router/gateway", "points": 5}],
 "evidence": {"observed": 17, "threshold": 10, "window_seconds": 5.0, "ports": [21, 22, 23], "first_packet": "...", "last_packet": "..."},
 "evidence_summary": ["17 distinct destination ports probed in 5.0 s (threshold 10)", "TCP SYN packets without completed handshakes"],
 "recommended_actions": ["Confirm whether 10.0.0.66 is an authorised scanner", "..."],
 "status": "OPEN", "occurrences": 1,
 "first_seen": "...", "last_seen": "...", "detected_at": "...",
 "acknowledged_at": null, "resolved_at": null, "notes_count": 0}
```
Detail endpoint adds `"notes": [{"id": 1, "author": "Operator", "text": "...", "action": "NOTE", "created_at": "..."}]`.

### `GET /api/threats/{id}` → Alert with `notes`.

### `PATCH /api/threats/{id}`
```json
{"status": "ACKNOWLEDGED", "note": "Checked with the lab admin", "author": "Operator"}
```
Both fields optional (at least one required). Allowed transitions: OPEN→ACKNOWLEDGED, OPEN→RESOLVED, ACKNOWLEDGED→RESOLVED, ACKNOWLEDGED→OPEN, RESOLVED→OPEN (re-open). Invalid → `409 INVALID_TRANSITION`. Status changes are also recorded as notes with `action` = `ACKNOWLEDGED | RESOLVED | REOPENED`. Returns the updated Alert (with notes).

### `POST /api/threats/{id}/notes` — body `{"text": "...", "author": "Operator"}` (text 1-2000 chars) → note.

---

## Analytics (database, historical)

### `GET /api/analytics/traffic?mode=&range=1h&date_from=&date_to=`
`range`: `15m | 1h | 6h | 24h | 7d | 30d | custom` (custom uses `date_from`/`date_to`).
```json
{"success": true, "data": {
  "mode": "ALL", "range": "1h", "period_start": "...", "period_end": "...", "bucket_seconds": 60,
  "series": [{"t": "...", "packets": 1200, "bytes": 800000, "tcp": 900, "udp": 200, "icmp": 10, "dns": 80, "other": 10, "inbound_bytes": 600000, "outbound_bytes": 150000}],
  "protocol_totals": {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0},
  "direction_totals": {"inbound_bytes": 0, "outbound_bytes": 0, "internal_bytes": 0},
  "top_sources": [{"ip": "...", "events": 120}],
  "top_destinations": [{"ip": "...", "events": 80}],
  "activity_timeline": [{"t": "...", "events": 40, "alerts": 1}],
  "has_data": true
}}
```

### `GET /api/analytics/threats?mode=&range=24h&date_from=&date_to=`
```json
{"success": true, "data": {
  "total": 14, "by_severity": {"LOW": 1, "MEDIUM": 5, "HIGH": 6, "CRITICAL": 2},
  "by_type": {"PORT_SCAN": 3, "BRUTE_FORCE": 2, "SUSPICIOUS_OUTBOUND": 3, "SYN_FLOOD": 1, "ICMP_ANOMALY": 2, "DNS_ANOMALY": 3},
  "by_status": {"OPEN": 9, "ACKNOWLEDGED": 2, "RESOLVED": 3},
  "by_rule": [{"rule_id": "port_scan.distinct_ports", "count": 3}],
  "top_sources": [{"ip": "10.0.0.66", "alerts": 5, "max_severity": "CRITICAL", "max_risk_score": 85}],
  "timeline": [{"t": "...", "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 0}],
  "bucket_seconds": 3600, "has_data": true
}}
```

---

## Simulation Lab

### `GET /api/simulation/scenarios`
```json
{"success": true, "data": [
  {"id": "normal", "name": "Normal network activity", "description": "...", "duration_seconds": null,
   "expected_detections": [], "continuous": true},
  {"id": "port_scan", "name": "Port scan pattern", "description": "...", "duration_seconds": 12,
   "expected_detections": ["PORT_SCAN"], "continuous": false}
]}
```
Scenario ids: `normal`, `port_scan`, `brute_force` (repeated connection attempts), `suspicious_outbound`, `syn_flood`, `dns_anomaly`, `icmp_anomaly`, `mixed` (the guided **RUN DEMO SCENARIO**).

### `POST /api/simulation/start`
```json
{"scenario": "mixed", "speed": 1.0, "seed": 42, "background_traffic": true}
```
`speed` 0.25-5.0, `seed` 0-2147483647 (same seed → same event sequence), all optional except `scenario`.
* If no simulation session is running, a new SIMULATION session starts (background "normal" traffic runs for the whole session when `background_traffic` is true).
* If a simulation session is already running and no attack scenario is in progress, the attack scenario is added to the current session.
* `409 CONFLICT` if live capture is running or another attack scenario is still in progress.
Returns `MonitoringStatus`.

### `POST /api/simulation/stop` → `MonitoringStatus` (ends the session; idempotent).
### `GET /api/simulation/status` → `MonitoringStatus.simulation`.
### `POST /api/simulation/reset` — body `{"confirm": true}` → deletes all SIMULATION-mode events, alerts, devices, sessions and snapshots, and clears in-memory simulation state. `409` while a simulation is running.

Legacy (kept for `simulate_attack.py`, **loopback clients only**, always labelled SIMULATION):
`POST /inject` and `POST /inject/batch` with the original event format (`event_type`: `connection | port_scan_probe | auth_failure | auth_success | data_transfer | dns_lookup | heartbeat`, plus optional `size_kb`).

---

## Reports & export

### `GET /api/reports?page=&page_size=` → paginated Report objects
```json
{"id": "NSR-20261122-7F3A2C", "report_type": "session", "title": "Session report — session #7",
 "mode": "SIMULATION", "period_start": "...", "period_end": "...", "session_id": 7,
 "created_at": "...", "file_size": 48213, "has_data": true,
 "summary": {"packets": 12840, "events": 4321, "alerts": 14, "critical": 2},
 "download_url": "/api/reports/NSR-20261122-7F3A2C/download"}
```

### `POST /api/reports/generate`
```json
{"report_type": "daily", "date": "2026-11-22", "mode": "ALL"}
{"report_type": "session", "session_id": 7}
{"report_type": "custom", "date_from": "2026-11-20", "date_to": "2026-11-22", "mode": "LIVE"}
```
Returns `201` with the Report object. When the period has no records the PDF is still generated and states clearly that **no data is available** (`has_data: false`).

### `GET /api/reports/{id}/download` → `application/pdf` attachment.

### `GET /api/export/threats.csv?<same filters as /api/threats>` → `text/csv` attachment.
### `GET /api/export/events.csv?mode=&session_id=&date_from=&date_to=&ip=&protocol=` → `text/csv` (max 100 000 rows).

---

## Settings

### `GET /api/settings`
```json
{"success": true, "data": {
  "settings": {
    "capture":    {"interface": null, "filter_preset": "all", "promiscuous": false, "internal_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "max_events_per_second": 200},
    "alerts":     {"cooldown_seconds": 60, "toast_min_severity": "MEDIUM", "sound": false, "status_window_minutes": 60},
    "retention":  {"event_retention_days": 7, "max_events": 200000, "alert_retention_days": 90},
    "simulation": {"speed": 1.0, "seed": 42, "background_traffic": true, "autostart_normal": false},
    "ui":         {"theme": "navy", "reduced_motion": false, "show_all_labels": false, "auto_rotate": false, "operator_name": "Operator"}
  },
  "rules": [{"rule_id": "port_scan.distinct_ports", "threat_type": "PORT_SCAN", "name": "Port scan (distinct ports)",
             "description": "...", "enabled": true, "base_score": 50,
             "params": {"threshold": 10, "window_seconds": 5},
             "param_schema": {"threshold": {"label": "Distinct ports", "min": 2, "max": 1000, "type": "int"},
                              "window_seconds": {"label": "Time window (s)", "min": 1, "max": 3600, "type": "float"}},
             "default_params": {"threshold": 10, "window_seconds": 5}}],
  "database": {"path": "...", "size_bytes": 81920, "schema_version": 1,
               "counts": {"devices": 13, "network_events": 4321, "threat_alerts": 14, "monitoring_sessions": 3,
                          "investigation_notes": 2, "traffic_snapshots": 120, "reports": 1}}
}}
```
`ui.theme`: `"navy"` (default) | `"classic"` (original NetSentinel terminal-green look).

### `PUT /api/settings`
Body: any subset — `{"capture": {...}, "alerts": {...}, "retention": {...}, "simulation": {...}, "ui": {...}, "rules": [{"rule_id": "...", "enabled": true, "base_score": 50, "params": {...}}]}`. Values are validated (ranges above, CIDR syntax, enum values); errors → `422 VALIDATION_ERROR` with `details: [{"field": "rules.port_scan.distinct_ports.params.threshold", "message": "must be between 2 and 1000"}]`. New thresholds apply immediately to the running detectors. Returns the same payload as GET.

### `POST /api/settings/rules/reset` → restores default rule parameters, returns GET payload.

### `POST /api/database/reset` — body `{"confirm": "RESET"}` (exact text) → deletes events, alerts, notes, devices, sessions, snapshots and reports; keeps settings and rules. `422 CONFIRMATION_REQUIRED` otherwise; `409` while monitoring/simulation is running.

---

## WebSocket `/ws`

One connection per browser tab. Every server message:
```json
{"type": "<type>", "seq": 1234, "ts": "2026-11-22T13:45:00.000Z", "data": { ... }}
```
`seq` increases by one per message (per server process). Clients should ignore messages with unknown `type`.

| type | when | data |
|---|---|---|
| `snapshot` | immediately after connect | `{"status": MonitoringStatus, "stats": {"LIVE": TrafficStats|null, "SIMULATION": TrafficStats|null}, "topology": {"LIVE": Topology, "SIMULATION": Topology}, "recent_alerts": [Alert...20], "recent_packets": [PacketSummary...50], "server": {"version": "2.0.0", "started_at": "...", "uptime_seconds": 10}}` |
| `stats` | every 1 s while a mode is active (and once when it stops) | TrafficStats without `series` plus `"point"` (one series point) |
| `packets` | every 0.5 s while active (sampled, ≤ 25 items) | `{"mode": "LIVE", "items": [PacketSummary]}` |
| `topology` | every 2 s while active, and after resets | Topology |
| `device_new` | first time a device is observed in a session | `{"mode": "...", "device": TopologyNode}` |
| `alert` | new alert | Alert |
| `alert_update` | aggregation (occurrences/severity change) or status change | Alert |
| `monitoring_status` | capture start/stop/error | MonitoringStatus |
| `simulation_status` | scenario start/phase change/progress (≤ 1/s)/finish/stop | MonitoringStatus |
| `data_reset` | database or simulation data reset | `{"scope": "all" | "SIMULATION"}` |
| `heartbeat` | every 10 s | `{"uptime_seconds": 120, "clients": 1}` |

PacketSummary: `{"id": "L-1532", "mode": "LIVE", "ts": "...", "protocol": "TCP", "src_ip": "...", "src_port": 51544, "dst_ip": "...", "dst_port": 443, "size": 74, "tcp_flags": "S", "info": "TCP SYN ..."}` (`id` is unique per server run).

Topology:
```json
{"mode": "SIMULATION", "generated_at": "...",
 "nodes": [{"id": "192.168.1.10", "ip": "192.168.1.10", "label": "web-srv-01", "device_type": "server",
            "type_basis": "Simulated device role: Web Server", "is_internal": true, "status": "critical",
            "active": true, "first_seen": "...", "last_seen": "...", "packets": 950, "bytes": 200000,
            "alert_count": 2, "max_severity": "CRITICAL", "is_monitor_host": false}],
 "edges": [{"id": "10.0.0.66>192.168.1.10", "source": "10.0.0.66", "target": "192.168.1.10",
            "packets": 40, "bytes": 2400, "protocols": ["TCP"], "last_seen": "...", "active": true,
            "status": "critical"}],
 "truncated": false, "total_nodes": 13}
```
At most 60 nodes (busiest + all alert-related) and 150 edges are sent.

Client → server: optional `{"type": "ping"}` → server replies `{"type": "pong"}`. Anything else is ignored.

---

## Additional fields (implementation notes)

* `source_ip` is `null` when a pattern has many sources (e.g. a distributed SYN flood) and `destination_ip` is `null` when it targets many hosts (port/ICMP sweeps, outbound volume to several destinations); the dashboard shows "multiple sources / hosts".
* Alert objects also include `threat_type_label`, `module`, `module_name`, `observed_value`, `updated_at`; `evidence.data_source` states `SIMULATION — synthetic events …` or `LIVE — passive packet capture`.
* Topology nodes also include `hostname`, `packets_sent`, `packets_received`, `bytes_sent`, `bytes_received`, `device_id` (database id for `GET /api/devices/{id}`). A host becomes a node only after it has itself sent traffic (probed but silent addresses and one-packet spoofed sources are not shown).
* Settings `rules[]` also include `module_name`, `threat_type_label`, `default_base_score`.
* `/api/analytics/traffic` also returns `totals: {packets, bytes, events, alerts}`.
* `/api/health` also returns `events_processed`, `events_dropped`.
* WebSocket connections whose browser `Origin` is not localhost / 127.0.0.1 / a configured CORS origin are rejected (close code 1008) to prevent cross-site WebSocket hijacking.
* Legacy `GET /health` keeps the original keys `status`, `clients`, `active_threats`.
