<p align="center">
  <img src="frontend/public/favicon.svg" width="64" height="64" alt="NetSentinel Pro" />
</p>

<h1 align="center">NetSentinel Pro</h1>

<p align="center">
  <strong>Advanced Real-Time Network Intrusion Detection, Threat Intelligence and 3D Network Visualization Platform</strong><br/>
  Final-year B.Tech (Information Technology) project — upgraded from the original <em>NetSentinel</em> prototype.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12-blue?style=flat-square" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/FastAPI-0.163-009688?style=flat-square" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-19-61dafb?style=flat-square" alt="React 19" />
  <img src="https://img.shields.io/badge/three.js-R3F-black?style=flat-square" alt="Three.js" />
  <img src="https://img.shields.io/badge/SQLite-SQLAlchemy-003B57?style=flat-square" alt="SQLite" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT" />
</p>

---

## What is NetSentinel Pro?

NetSentinel Pro is a network security monitoring platform that:

- **Monitors real traffic passively** (LIVE mode) — Scapy reads packet *headers* on an interface you are authorised to monitor (Npcap on Windows). Payloads, passwords and tokens are never read or stored. Nothing is ever sent on the network.
- **Demonstrates attacks safely** (SIMULATION mode) — a Simulation Lab generates clearly labelled, reproducible synthetic events (port scan, brute force, exfiltration indicators, SYN flood, DNS and ICMP anomalies) that flow through **the same detection engine** as live traffic.
- **Detects suspicious patterns** with six explainable rule-based modules (15 rules) and a **transparent risk score** (not an AI probability).
- **Visualises the network in 3D** (React Three Fiber) — devices as typed, colour-coded nodes, connections as animated links, suspicious nodes highlighted.
- **Keeps history** in SQLite — alerts with evidence, investigation notes and acknowledge / resolve / reopen workflow survive restarts.
- **Reports** — PDF security reports (daily, session, custom range) and CSV exports built only from stored records.

> **LIVE vs SIMULATION is always explicit.** The system is in exactly one state (`IDLE`, `LIVE` or `SIMULATION`); every event, alert, device and report is labelled with its mode, and the dashboard shows a permanent mode badge.

## Quick start (Windows 10/11)

Requirement: **Python 3.12 (64-bit)**. That is all you need for the demo — the dashboard is shipped pre-built and the Python packages are bundled in `backend\wheels`, so the first start works even without internet. Node.js is only needed for frontend development; Npcap only for live capture.

1. Unzip `NetSentinel-Pro-Final.zip`.
2. Double-click **`RUN_PROJECT.bat`**. The first run creates `backend\.venv` and installs the bundled packages (1–3 minutes), then opens the dashboard at <http://127.0.0.1:8000>.
3. Open **Simulation Lab → RUN DEMO SCENARIO** (no administrator rights needed).
4. Stop everything with **`STOP_PROJECT.bat`**.

Other scripts: `START_BACKEND.bat` (backend + pre-built dashboard on <http://127.0.0.1:8000>, API docs at `/docs`), `START_FRONTEND.bat` / `RUN_PROJECT.bat dev` (Vite development server with hot reload on <http://127.0.0.1:5173>, needs Node.js 22+). Full instructions, Npcap setup and troubleshooting: **[INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md)**.

Manual start (any OS):

```bash
# Backend
cd backend
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python run.py                    # http://127.0.0.1:8000

# The backend also serves the pre-built dashboard (frontend/dist) at http://127.0.0.1:8000

# Frontend development server (optional, second terminal, needs Node.js)
cd frontend
npm install
npm run dev                      # http://127.0.0.1:5173
```

## Features

| Area | What works |
|---|---|
| Live monitoring | Interface discovery, start/stop from the dashboard, safe BPF presets, promiscuous mode off by default, "I am authorised" confirmation, metadata extraction (IPs, ports, protocol, size, timestamp, TCP flags, ICMP type, DNS query/rcode), capability detection with honest errors (Npcap missing, no admin/root) |
| Detection engine | Modules A-F: port scan (distinct ports, host sweep), brute-force patterns (auth failures, repeated login-service connections), suspicious outbound (volume, large transfer, destination fan-out, beacon-like repeats), SYN flood (rate + incomplete handshakes), ICMP (burst, sweep), DNS (rate, long names, unique sub-domains, NXDOMAIN) |
| Scoring | Rule base score + intensity (+10 per threshold doubling, max 30) + external source (+10) + critical target (+5) + repetition (+5) → LOW / MEDIUM / HIGH / CRITICAL, with the full breakdown stored per alert |
| Dashboard | Overview metrics, live 3D topology, traffic charts, threat feed, system health (backend / WebSocket / capture / database / uptime) |
| Threat management | History with IP search, type/severity/status/mode/date filters, sorting, pagination, evidence view, notes, acknowledge/resolve/reopen, CSV export |
| Devices | Inventory by IP with inferred role (and the basis of the inference), first/last seen, events, status, related alerts |
| Analytics | Traffic over time, protocol distribution, inbound vs outbound, top sources/destinations, activity timeline, threat analytics |
| Simulation Lab | 8 scenarios incl. guided *RUN DEMO SCENARIO*, speed and seed control (reproducible), STOP SIMULATION, reset simulation data |
| Reports | PDF (daily / session / custom range) with branding, report ID, session details, breakdowns, top suspicious IPs, evidence, recommendations, conclusion; explicit "no data" reports; CSV for threats and events |
| Settings | Interface & capture options, all detection thresholds (validated, applied live), alert preferences, retention, simulation defaults, backend URL, theme (navy / classic NetSentinel), database info & reset (type `RESET`) |

## Architecture

```mermaid
flowchart LR
  NIC["Network interface"] -->|"passive, headers only"| CAP["Scapy AsyncSniffer"]
  LAB["Simulation Lab"] --> PROC
  CLI["simulate_attack.py → /inject (localhost)"] --> PROC
  CAP --> PROC["Event processor (per mode)"]
  PROC --> STATS["Traffic statistics"]
  PROC --> TOPO["Topology / devices"]
  PROC --> DET["Detection engine A-F + risk score"]
  DET --> DB[("SQLite")]
  STATS --> DB
  TOPO --> DB
  PROC --> WS["WebSocket /ws"]
  DB --> API["REST /api/*"]
  WS --> UI["React dashboard + 3D view"]
  API --> UI
```

Details: [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md) (analysis of the original project and design), [docs/API_REFERENCE.md](docs/API_REFERENCE.md) (REST + WebSocket contract).

## Demonstration script (≈ 5 minutes)

1. **Overview** — system status *IDLE*, all metrics zero (nothing is faked).
2. **Simulation Lab → RUN DEMO SCENARIO** — the mode badge switches to **SIMULATION**; background office traffic appears in the 3D graph.
3. Watch the phases: port scan → SSH brute-force pattern → large upload + beaconing → SYN flood → DNS anomalies → ICMP sweep/burst. Nodes turn yellow/orange/red, alerts stream into the threat feed, the expected-vs-detected checklist fills up.
4. **Threat History** — open an alert: evidence, risk-score breakdown, recommended actions; acknowledge it, add a note, resolve it.
5. **Live Network** — click a node: details, peers, related alerts; reset camera, fullscreen.
6. **Reports** — generate a *Session report* and open the PDF; export CSV.
7. *(Optional, Npcap installed)* **STOP SIMULATION**, then on **Live Network** pick your Wi-Fi interface, tick "I am authorised", **Start Monitoring** and browse a website — real packets, protocols and devices appear under **LIVE**.

## Project structure

```
NetSentinel-Pro/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI app factory, CORS, routers, static dashboard
│   │   ├── config.py          # environment / .env configuration (localhost defaults)
│   │   ├── database.py        # SQLite engine, WAL, schema init & migration hook
│   │   ├── models.py          # 9 tables (devices, network_events, threat_alerts, …)
│   │   ├── events.py          # NetworkEvent — common format for live & simulated data
│   │   ├── capture.py         # passive Scapy capture, interface discovery, permissions
│   │   ├── detector.py        # detection engine, modules A-F (+ original ThreatDetector API)
│   │   ├── rules.py           # rule catalogue, thresholds, recommendations
│   │   ├── scoring.py         # transparent risk score & severity
│   │   ├── simulator.py       # original simulator + Simulation Lab scenarios
│   │   ├── processor.py       # stats → topology → detection → persistence pipeline
│   │   ├── runtime.py         # state machine, capture & simulation controllers
│   │   ├── ws_manager.py      # WebSocket broadcasting
│   │   ├── services/          # settings, queries, analytics, PDF/CSV reports
│   │   └── api/               # REST + WebSocket routers
│   ├── tests/                 # pytest suite (unit, API, WebSocket, persistence)
│   ├── simulate_attack.py     # original CLI attack injector (upgraded)
│   ├── run.py                 # launcher
│   └── requirements.txt
├── frontend/                  # React 19 + Vite + R3F dashboard
├── docs/                      # API reference, report, presentation, diagrams, screenshots
├── backup/                    # untouched original NetSentinel source
├── RUN_PROJECT.bat · START_BACKEND.bat · START_FRONTEND.bat · STOP_PROJECT.bat
├── INSTALLATION_GUIDE.md · DEVELOPMENT_PLAN.md · VIVA_QUESTIONS.md
└── .env.example
```

## Testing

```bash
cd backend && python -m pytest          # unit + API + WebSocket + persistence tests
cd frontend && npm test && npm run lint && npm run build
```

Actual results of the final test run are recorded in [docs/TEST_REPORT.md](docs/TEST_REPORT.md).

## Security & privacy

- Passive capture only; no packet injection, spoofing, scanning or credential collection anywhere in the code.
- Only header metadata is stored; DNS query names (needed for DNS-anomaly detection) are truncated to 255 characters.
- Backend and dashboard listen on `127.0.0.1` only; CORS and WebSocket origins are restricted to localhost; `/inject` accepts loopback clients only.
- No secrets in code; configuration via environment variables / `.env`.
- Validated inputs, parameterised SQL (SQLAlchemy), safe report file paths, CSV formula-injection protection.

## Limitations

- Encrypted traffic is not inspected — live brute-force detection is a connection-pattern indicator, not proof of failed logins.
- Rule-based detection can produce false positives/negatives; thresholds are tunable and every alert needs analyst verification.
- Live capture needs Npcap (Windows) or root/CAP_NET_RAW (Linux/macOS); on switched/Wi-Fi networks you mostly see your own computer's traffic.
- NetSentinel Pro is an educational IDS and does not replace enterprise IDS/IPS products (e.g. Suricata, Zeek, commercial NDR).

## Credits & licence

Based on the original **NetSentinel** prototype (MIT licence, "by Abhinav"). Upgraded to NetSentinel Pro as a final-year project. Licensed under the MIT Licence — see [LICENSE](LICENSE).
