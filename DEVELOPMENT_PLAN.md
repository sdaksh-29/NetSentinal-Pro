# NetSentinel Pro — Development Plan

**Project:** NetSentinel Pro — Advanced Real-Time Network Intrusion Detection, Threat Intelligence and 3D Network Visualization Platform
**Baseline:** `NetSentinel-main.zip` (original NetSentinel, imported unchanged as the first git commit and backed up in `backup/NetSentinel-original-source.zip`)

---

## 1. Analysis of the original NetSentinel

### 1.1 Inventory (46 files)

| Area | Files | Purpose |
|---|---|---|
| Backend | `backend/app/main.py` | FastAPI app, in-memory state, `/ws` WebSocket, `/inject`, `/inject/batch`, `/health` |
| | `backend/app/detector.py` | `ThreatDetector` — 3 rules: port scan (≥10 ports / 5 s), brute force (≥5 auth failures / 10 s), data exfiltration (single transfer ≥ 50 MB) |
| | `backend/app/simulator.py` | 12-device simulated LAN (192.168.1.x), attacker node `10.0.0.66`, base links, `generate_normal_event()` |
| | `backend/simulate_attack.py` | CLI tool that POSTs port-scan probes / auth failures to `/inject` using `httpx` |
| | `backend/requirements.txt`, `backend/Dockerfile` | fastapi 0.115, uvicorn 0.30, websockets 12, scapy 2.5 · Python 3.11 image |
| Frontend | `src/App.jsx`, `src/main.jsx`, `src/index.css` | Single-screen grid: status bar, 3D graph, event log, threat timeline, CRT scanline overlay |
| | `src/hooks/useNetworkSocket.js` | Native WebSocket client with exponential back-off; positions nodes on a Fibonacci sphere |
| | `src/hooks/useThreatTimeline.js`, `useUptime.js` | 10-second threat buckets; client uptime counter |
| | `src/scene/*` | React Three Fiber scene: `NetworkGraph`, `NetworkNode` (icosahedron), `ConnectionLine` (travelling packet pulse), `ShockwaveRing`, `NodeLabel` (drei `Html`), `AmbientParticles` |
| | `src/components/*` | `StatusBar`, `EventLog`, `ThreatTimeline` (hand-rolled SVG chart), `ScanlineOverlay` |
| | `package.json`, `vite.config.js`, `Dockerfile` | React 19, Vite 8, three 0.185, R3F 9, drei 10, Tailwind 4, oxlint |
| Ops | `docker-compose.yml`, `README.md`, `LICENSE` (MIT) | Two-container setup, demo guide |

### 1.2 How the original works

```mermaid
flowchart LR
  SIM["simulator.py\n(normal events every 1-3 s)"] --> MAIN
  CLI["simulate_attack.py\nPOST /inject"] --> Q["asyncio.Queue"] --> MAIN
  MAIN["main.py\nThreatDetector.analyze()"] -->|"broadcast JSON"| WS["/ws WebSocket"]
  WS --> HOOK["useNetworkSocket"] --> SCENE["3D NetworkGraph"] & LOG["EventLog"] & TL["ThreatTimeline"]
```

* Everything is simulated; nothing is stored; all state lives in Python globals and React state.
* The backend starts streaming fake "normal" traffic automatically at boot.

### 1.3 Bugs, gaps and compatibility problems found

| # | Finding | Impact |
|---|---|---|
| 1 | **No real packet capture.** Scapy is listed in `requirements.txt` but never imported; the README's "real traffic mode" does not exist. | Core feature missing |
| 2 | **No persistence.** Alerts, events and devices are lost on restart; the threat counter is a client-side counter that resets on page reload. | Core feature missing |
| 3 | `simulate_attack.py` imports `httpx`, which is **not in `requirements.txt`** → `ModuleNotFoundError`. | Demo script crashes on a fresh install |
| 4 | Data-exfiltration rule is **unreachable**: the `InjectedEvent` model has no `size_kb` field (Pydantic drops it) and no script/scenario produces it. | Rule never fires |
| 5 | The attacker node is announced **once** (`attacker_injected` is never reset). Browsers that connect/reconnect later receive the base topology without it, and threat events then reference a node that does not exist on their graph. | Broken after reconnect |
| 6 | Node/edge threat state **never decays or resets**; nodes stay red forever and spawn shockwaves indefinitely. | Misleading UI |
| 7 | WebSocket hook can open **duplicate connections** under React StrictMode (old socket's `onclose` schedules a reconnect after cleanup; only `OPEN` is checked, not `CONNECTING`), and a stale socket can flip the status to "disconnected" while a new one is open. | Violates "no uncontrolled WebSocket connections" |
| 8 | CORS `allow_origins=["*"]` with `allow_credentials=True`; backend documented on `0.0.0.0`; Vite bound to `0.0.0.0`; `/inject` unauthenticated → anyone on the LAN can inject fake alerts. | Security |
| 9 | Detector uses wall-clock `time.time()` instead of event timestamps → batch/replayed events are evaluated incorrectly and tests cannot be deterministic. | Accuracy / testability |
| 10 | Severity model has only `medium`/`critical`; no LOW/HIGH, no risk score, no structured evidence, no recommended actions, no LIVE/SIMULATION label. | Requirements gap |
| 11 | Docker: `VITE_WS_URL` is passed at **runtime** but Vite env vars are **build-time**; the static `serve` container has no `/ws` proxy → WebSocket broken in Docker. `version:` key in compose is obsolete. | Docker path broken |
| 12 | Fonts load from Google Fonts CDN → typography breaks in offline college labs. | Demo reliability |
| 13 | `socket.io-client` dependency is unused. Event-log React keys are index-based. `ShockwaveRing` calls a state setter during render when reduced motion is on. `AmbientParticles` uses the pre-R3F-v9 `bufferAttribute` prop style. | Code quality |
| 14 | Hard-coded 12-node layout with drei `Html` labels on every node — will not scale to real networks with dozens/hundreds of IPs. | Performance |

---

## 2. Target architecture

```mermaid
flowchart TB
  subgraph Sources["Event sources (same NetworkEvent format)"]
    CAP["Live capture\nScapy AsyncSniffer (passive)\nNpcap on Windows"]
    SIM["Simulation Lab\nscenario engine (seeded, reproducible)"]
    CLI["simulate_attack.py / POST /inject\n(localhost only, SIMULATION label)"]
  end
  CAP --> PROC
  SIM --> PROC
  CLI --> PROC
  subgraph Core["Event processor (one pipeline per mode: LIVE / SIMULATION)"]
    PROC["EventProcessor"] --> STATS["TrafficStats\npps, throughput, protocols, top talkers"]
    PROC --> TOPO["TopologyTracker\ndevices, links, inferred types, status"]
    PROC --> DET["DetectionEngine\nmodules A-F + transparent risk scoring"]
    DET --> ALERTS["Alert manager\nde-duplication, aggregation"]
  end
  STATS & TOPO & ALERTS --> DB[("SQLite via SQLAlchemy\nWAL mode")]
  STATS & TOPO & ALERTS --> WSM["WebSocket manager\nsnapshot + sequenced messages"]
  DB --> API["REST API /api/*\nFastAPI + Pydantic"]
  API --> REP["Reports\nReportLab PDF + CSV (pandas)"]
  WSM --> UI["React + Vite dashboard\nR3F 3D topology, Recharts"]
  API --> UI
```

### 2.1 Key design decisions

1. **One event format for everything.** Live packets, simulated scenarios and legacy `/inject` events are all converted into a `NetworkEvent` (metadata only: IPs, ports, protocol, size, TCP flags, ICMP type, DNS query name/type/rcode). The **same detection engine** processes all of them — the simulation exercises the real detection code.
2. **Strict mode separation.** The system state is `IDLE`, `LIVE` or `SIMULATION` (mutually exclusive). Each mode has its own statistics, topology and detector state; every event, alert, device, session and traffic snapshot is stored with its `mode`. The UI shows a permanent mode badge, and simulated data is always labelled "SIMULATION — synthetic events".
3. **Passive, metadata-only capture.** Scapy `AsyncSniffer(store=False)`; promiscuous mode off by default; BPF filter limited to safe presets; payload bytes are never read or stored (only DNS question names, which are needed for DNS-anomaly detection, truncated to 255 chars). No injection, spoofing, scanning or ARP manipulation exists anywhere in the code.
4. **Honest capability reporting.** On start-up the backend detects whether capture is possible (Scapy import, Npcap on Windows, root/CAP_NET_RAW on Linux). If not, the API returns `CAPTURE_UNAVAILABLE` / `PERMISSION_DENIED` with instructions and the UI offers the Simulation Lab instead. The UI never shows "LIVE" unless the sniffer thread is actually running.
5. **Event-time sliding windows.** Detection uses event timestamps (not wall-clock), bounded LRU state per key (protects memory against spoofed-source floods), and per-rule suppression windows so a sustained pattern produces one aggregated alert instead of thousands.
6. **Transparent rule-based risk score** (0-100), explicitly *not* an ML probability:
   `risk = base score of rule + intensity (10 points per doubling of the threshold, max 30) + 10 if the source is external + 5 if the target is a server/router/gateway + 5 if the alert repeated ≥ 3 times` (capped at 100).
   Severity: `0-39 LOW · 40-59 MEDIUM · 60-79 HIGH · 80-100 CRITICAL`. Every alert stores its score breakdown.
7. **Storage strategy.** Every packet updates in-memory statistics, but only *notable* events are stored as rows (TCP connection attempts, first packet of UDP flows, ICMP, DNS queries, auth events, simulated transfers) with a write-rate cap; 10-second traffic snapshots are stored for historical charts and reports. Retention (days / max rows) is configurable.
8. **Localhost by default.** Backend binds `127.0.0.1:8000`, Vite binds `127.0.0.1:5173`, CORS restricted to those origins, `/inject` accepts loopback clients only, no secrets in code, `.env` support.

### 2.2 Detection modules (all thresholds editable in Settings → Detection)

| Module | Rule id | Default trigger | Base score |
|---|---|---|---|
| A. Port scanning | `port_scan.distinct_ports` | ≥ 10 distinct destination ports on one host from one source in 5 s (TCP SYN-only / UDP to ports < 1024) | 50 |
| | `port_scan.host_sweep` | same source probes ≥ 20 distinct hosts on the same port in 10 s | 50 |
| B. Brute-force patterns | `brute_force.auth_failures` | ≥ 5 authentication-failure events (only when an auth event source exists, e.g. simulated SSH log) in 10 s | 55 |
| | `brute_force.repeated_connections` | ≥ 15 new TCP connections to one authentication service port (22, 3389, 21, 23, 445, 3306, …) in 60 s — *pattern indicator only, credentials are never inspected* | 45 |
| C. Suspicious outbound / exfiltration indicators | `exfil.outbound_volume` | ≥ 50 MB from an internal host to external hosts in 60 s | 45 |
| | `exfil.large_transfer` | single transfer / flow ≥ 50 MB outbound | 45 |
| | `exfil.destination_fanout` | internal host contacts ≥ 100 distinct external hosts in 60 s | 35 |
| | `exfil.repeated_unusual_destination` | ≥ 20 connections to the same external host on an uncommon port in 300 s (beacon-like) | 40 |
| D. SYN flood indicators | `syn_flood.syn_rate` | ≥ 150 SYNs to one target in 5 s with ≥ 70 % incomplete handshakes | 60 |
| E. ICMP anomalies | `icmp.rate` | ≥ 50 ICMP packets from one source in 5 s | 35 |
| | `icmp.sweep` | echo requests to ≥ 10 distinct hosts in 10 s | 40 |
| F. DNS anomalies | `dns.query_rate` | ≥ 80 DNS queries from one host in 10 s | 35 |
| | `dns.long_query` | query name ≥ 80 characters or a label ≥ 45 characters | 40 |
| | `dns.unique_subdomains` | ≥ 25 distinct sub-domains of one parent domain in 60 s | 45 |
| | `dns.nxdomain_rate` | ≥ 20 NXDOMAIN responses to one host in 60 s | 35 |

All alert texts use indicator language ("pattern consistent with…", "requires verification"); no domain or host is ever labelled malicious.

### 2.3 Database (SQLite + SQLAlchemy 2.x)

`monitoring_sessions`, `devices` (unique per `mode`+`ip`), `network_events`, `threat_alerts`, `investigation_notes`, `detection_rules`, `application_settings`, plus `traffic_snapshots` (historical charts/reports) and `reports` (generated PDF metadata). Foreign keys, indexes on timestamps/IPs/severity/status/mode, `PRAGMA foreign_keys=ON`, WAL journal. Schema initialisation is idempotent (`create_all`), versioned with `PRAGMA user_version` and a migration hook. Database reset requires the typed confirmation `RESET`.

### 2.4 Backend API (FastAPI, envelope `{success, data, meta?}` / `{success:false, error:{code,message,details}}`)

`GET /api/health` · `GET /api/dashboard/overview` · `GET /api/network/interfaces` · `POST /api/monitoring/start|stop` · `GET /api/monitoring/status` · `GET /api/traffic/statistics` · `GET /api/devices` (+ `/{id}`) · `GET /api/events` · `GET /api/sessions` · `GET /api/threats` · `GET|PATCH /api/threats/{id}` (+ `POST /{id}/notes`) · `GET /api/reports` · `POST /api/reports/generate` · `GET /api/reports/{id}/download` · `GET /api/export/threats.csv|events.csv` · `GET /api/simulation/scenarios|status` · `POST /api/simulation/start|stop|reset` · `GET|PUT /api/settings` · `POST /api/settings/rules/reset` · `POST /api/database/reset` · `GET /api/analytics/traffic|threats` · WebSocket `/ws`. Legacy `/health`, `/inject`, `/inject/batch` are kept for backward compatibility. Full contract: `docs/API_REFERENCE.md`.

### 2.5 Frontend

React 19 + Vite 8 + React Router, Tailwind CSS 4 with a dark-navy design system, Recharts, Lucide icons, React Three Fiber/drei, bundled fonts (`@fontsource`, works offline). Pages: Overview · Live Network · Threat Intelligence · Threat History · Device Inventory · Traffic Analytics · Simulation Lab · Reports · Settings. One controlled WebSocket connection (store + `useSyncExternalStore`), snapshot resync after reconnect, de-duplication by alert id / sequence number. The original scene components (`NetworkNode`, `ConnectionLine`, `ShockwaveRing`, `NodeLabel`, `AmbientParticles`) are preserved and upgraded (typed node shapes, status colours, selection, side panel, legend, reset camera, fullscreen). The original green "terminal" look is kept as an optional *Classic* theme.

---

## 3. Dependencies

| Layer | Package | Why |
|---|---|---|
| Backend | fastapi, uvicorn[standard], pydantic | API, WebSocket, validation |
| | scapy | passive capture + interface discovery (needs **Npcap** on Windows) |
| | sqlalchemy | ORM over SQLite |
| | pandas | analytics aggregation for reports / CSV |
| | reportlab | PDF reports (built-in charts, no matplotlib) |
| | httpx | `simulate_attack.py` CLI + API tests |
| Backend dev | pytest | automated tests |
| Frontend | react, react-dom, react-router-dom | UI + routing |
| | three, @react-three/fiber, @react-three/drei | 3D topology (existing) |
| | recharts, lucide-react | charts, icons |
| | tailwindcss, @tailwindcss/vite | styling (existing) |
| | @fontsource/inter, @fontsource/jetbrains-mono | offline fonts |
| Frontend dev | vite, @vitejs/plugin-react, oxlint, vitest | build, lint, unit tests |
| Removed | socket.io-client | unused |

Target runtime: **Windows 10/11, Python 3.12, Node.js 25 (npm 11)**; also works on Linux/macOS. The documentation (report, slides, diagrams) was prepared with python-docx, python-pptx, matplotlib and Graphviz; these tools are not needed to run the app.

---

## 4. Implementation stages

| Phase | Work | Exit criteria |
|---|---|---|
| 1 | Inspect original, back up, write this plan | Plan committed |
| 2 | Fix original issues (httpx dep, exfil rule, reconnect topology, duplicate sockets, CORS) and keep the original simulation flow working through the new pipeline | Original demo flow reproducible |
| 3 | Database layer, models, settings, sessions, persistence | Alerts survive restart |
| 4 | Passive capture: interface discovery, start/stop, permission handling, packet → metadata parser | Capture works with privileges; graceful errors without |
| 5 | Detection engine modules A-F, risk scoring, alert aggregation | Unit tests per rule |
| 6 | Dashboard shell, design system, 3D visualisation upgrade | All pages render with live data |
| 7 | Analytics, threat history, reports (PDF/CSV) | Reports from real DB data |
| 8 | Settings, device inventory | Thresholds editable & applied live |
| 9 | Windows scripts, README, installation guide, report (DOCX/PDF), PPT, viva | Docs complete |
| 10 | Full test pass (pytest, frontend build/lint/unit, browser E2E + screenshots), bug fixing, packaging | `NetSentinel-Pro-Final.zip` |

## 5. Testing strategy

* **Unit:** each detection rule with deterministic timestamps; risk scoring; packet parser using crafted Scapy packets (offline, no network access); IP classification.
* **API/integration:** FastAPI `TestClient` — health, overview, threats filtering/pagination/patch/notes, settings validation, reports + CSV, DB reset confirmation, simulation scenarios end-to-end (events → alerts → DB), persistence across app restarts, WebSocket snapshot/alerts, capture-unavailable handling.
* **Frontend:** `vite build`, `oxlint`, Vitest unit tests for store/format/layout helpers.
* **End-to-end:** backend + frontend running, headless Chrome (Playwright) visits every page, runs scenarios, checks console errors, simulates backend disconnection, captures the screenshots used in the documentation.
* Only results that were actually executed are reported in `docs/TEST_REPORT.md`.

## 6. Known constraints / risks

* Development and automated testing run on Linux; Windows `.bat` scripts and Npcap capture must be verified on the target Windows laptop (documented checklist in `INSTALLATION_GUIDE.md`).
* Live capture needs Npcap (Windows) or root/CAP_NET_RAW (Linux); the simulation demo needs no special permissions.
* Encrypted traffic cannot be inspected — brute-force detection on live traffic is a connection-pattern indicator, not proof of failed logins.
* Rule-based detection produces false positives/negatives; thresholds are tunable and every alert requires analyst verification. NetSentinel Pro is an educational IDS, not a replacement for enterprise IDS/IPS products.

---

## 7. Implementation status and decisions taken during development

| Phase | Status | Notes |
|---|---|---|
| 1 Analysis & plan | Done | Original backed up (`backup/`), 14 issues documented above |
| 2 Fix original | Done | All 14 issues addressed; original simulator data, `ThreatDetector.analyze()` API, `/inject`, `/health` and `simulate_attack.py` (now also `--type exfil|all`, `--scenario`) preserved |
| 3 Database | Done | 9 tables, WAL, FK, indexes, versioned schema init; history survives restarts (tested) |
| 4 Live capture | Done | Verified with real packets in an isolated Linux container (Python 3.12) via `backend/tools/live_capture_selftest.py`; fixes found there: protocol layers pre-loaded, loopback interface resolution, loopback de-duplication, clean stop. Windows/Npcap must be confirmed on the target laptop with the same self-test |
| 5 Detection engine | Done | 6 modules / 15 rules, alert escalation when an attack doubles in intensity, aggregation, transparent scoring; normal background traffic produces no alerts (tested over 5 virtual minutes) |
| 6 Dashboard & 3D | Done | 9 pages + 404, single WebSocket store, typed/colour-coded 3D nodes, legend, selection panel, reset camera, fullscreen, classic theme |
| 7 Analytics, history, reports | Done | pandas analytics, ReportLab PDF (daily / session / custom, local-day aware, explicit "no data" report), CSV with formula-injection protection |
| 8 Settings & devices | Done | Validated settings + thresholds applied live; device inventory (IP-only identity, inferred role with basis) |
| 9 Docs | Done | README, INSTALLATION_GUIDE, DEMO_GUIDE, API_REFERENCE, TEST_REPORT, report (DOCX/PDF), presentation, viva questions |
| 10 Testing | Done | See `docs/TEST_REPORT.md` (backend pytest on Python 3.13 and 3.12, frontend Vitest/lint/build, browser E2E with screenshots, live-capture self-test) |

Decisions made while implementing:

* **Run without Node.js:** the release contains the pre-built dashboard (`frontend/dist`), served by the backend at `http://127.0.0.1:8000`; `RUN_PROJECT.bat` therefore needs only Python. The Vite dev server remains available (`RUN_PROJECT.bat dev`, `START_FRONTEND.bat`).
* **Offline first start:** Windows wheels for Python 3.12 (64-bit) are bundled in `backend/wheels`; the start script falls back to the internet if they do not match.
* **Default capture filter = "all"**: BPF compilation needs libpcap/Npcap; "all" works everywhere, presets remain available.
* **Devices only from senders:** probed-but-silent addresses and one-packet spoofed sources are not shown as devices (avoids phantom nodes during scans/floods).
* **Background traffic is not accelerated** by the simulation speed (only attack phases are), so faster demos do not create false positives.
* **Docker consolidated** into one root `Dockerfile` (API + dashboard on one port, image build verified); the original separate frontend container (broken WebSocket) was removed.
* **Privacy of the release:** test artefacts are scrubbed of host names and absolute paths; screenshots blur interface/IP lists of the build machine.
