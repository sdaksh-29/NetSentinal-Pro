# NetSentinel Pro — Demonstration Guide

A step-by-step script for the project evaluation (≈ 10 minutes), with what to click, what the examiner will see and what to say. Everything shown in **SIMULATION** mode is synthetic and labelled as such; everything in **LIVE** mode is real traffic from your own laptop.

---

## 0. Before the evaluation (5 minutes, once)

1. Run `RUN_PROJECT.bat` once at home with internet so all packages are installed.
2. Optional for live capture: install Npcap (see `INSTALLATION_GUIDE.md`) and run
   `backend\.venv\Scripts\python backend\tools\live_capture_selftest.py` — it must print `RESULT: PASS`.
3. Optional: **Settings → Database → Reset database** (type `RESET`) for a clean start.
4. Close other heavy programs; use Chrome or Edge with hardware acceleration on.

> If anything goes wrong on the day, the **Simulation Lab works offline and without administrator rights** — it is the safe demo path.

---

## 1. Opening (Overview page) — 1 min

**Do:** start `RUN_PROJECT.bat`; the dashboard opens on **Overview**.

**Show:** the top bar (system status *Operational*, mode **IDLE**, live clock, notifications, operator), the metric cards at **0**, the empty 3D topology and *System health* (backend, WebSocket, capture, database, uptime).

**Say:** "Nothing on this screen is hard-coded. All numbers come from the backend database or the live WebSocket stream — that is why everything is zero before monitoring starts. The status lights are real health checks, they never show green when a service is down."

---

## 2. Simulation Lab — full attack demo — 3 min

**Do:** **Simulation Lab → RUN DEMO SCENARIO** (≈ 70 s at speed 1×).

**Show:**
- The mode badge changes to **SIMULATION** and a purple banner says *synthetic events, not real network traffic*.
- The progress bar and phase name: baseline → port scan → SSH brute force → large upload & beaconing → SYN flood → DNS anomalies → ICMP sweep/burst.
- The *Expected vs detected* checklist ticking off the six threat categories.
- The 3D graph on the same page: the attacker `unknown-external` appears, nodes change colour (yellow → orange → red), shockwave rings on critical nodes.

**Say:** "The simulator generates packet metadata — the same format the live sniffer produces — and feeds it into the *same* detection engine. So the simulation proves the real detection code, it is not an animation. The scenario is seeded, so it is reproducible."

---

## 3. Overview with data — 1 min

**Do:** open **Overview** while the scenario runs.

**Show:** packets analysed, alerts, active and critical threats, devices, throughput, packets per second; the live traffic chart and protocol donut; the real-time threat feed with severity badges.

**Say:** "Severity comes from a transparent risk score, not from AI. For example the SYN flood: base 60 points, +20 because the SYN rate was more than four times the threshold, +10 because the sources are outside the network, +5 because the target is a server, +5 because it repeated three times — 100, critical."

---

## 4. Live Network (3D topology) — 1 min

**Do:** **Live Network**; rotate (drag), zoom (scroll), pan (right-drag); click `web-srv-01`.

**Show:** node shapes (router ◆, server ■, client ●, unknown wireframe), status colours, the legend, the side panel (IP, inferred role and *why* it was inferred, first/last seen, traffic, peers = source/destination relationships, recent alerts), **Reset camera**, **Fullscreen**.

**Say:** "Devices are identified only by IP address. For live traffic the role is inferred from behaviour — for example 'responded to connections on port 443' — and the basis is shown. We never claim a MAC address or host name we cannot see."

---

## 5. Threat History — investigation workflow — 1.5 min

**Do:** **Threat History** → search `10.0.0.66` → open the *Port scan* alert.

**Show:** evidence bullets (17–20 distinct ports in 5 s), the score-breakdown table, recommended defensive actions, timestamps, mode badge. Click **Acknowledge**, type a note, **Save note**, then **Resolve**. Point out that the node colour in the 3D view returns to normal once its alerts are resolved.

**Say:** "Alerts are stored in SQLite with their evidence, so the history survives restarts. Status changes are recorded as investigation notes — that is the audit trail of the analyst."

---

## 6. Device Inventory & Traffic Analytics — 1 min

**Do:** **Device Inventory** → filter *Critical* → open `web-srv-01`. Then **Traffic Analytics** → range *15 min*.

**Show:** first/last seen, total events, related alerts; traffic over time, TCP/UDP/ICMP/DNS distribution, inbound vs outbound, top sources/destinations, activity timeline.

---

## 7. Reports — 1 min

**Do:** **Reports → Session** → pick the simulation session → **Generate report** → **Download**. Export **threats CSV**.

**Show:** the PDF: branding, report ID, timestamps, mode, session details, severity/category breakdown, top suspicious IPs, alert evidence, recommended actions, conclusion. Generate a *Custom range* report for an old date to show the explicit **"No data is available"** page.

**Say:** "Reports are built only from database records; with no data the report says so instead of inventing numbers."

---

## 8. Live monitoring (real traffic) — 1.5 min, optional

**Do:** **Simulation Lab → STOP SIMULATION**. Then **Live Network**: choose the Wi-Fi/Ethernet interface, tick **"I am authorised to monitor this network"**, **Start Monitoring**, browse any website for 20 seconds, then **Stop Monitoring**.

**Show:** the red **CAPTURE ACTIVE** indicator, the badge **LIVE**, real packets in the packet feed, protocol distribution, your gateway and the websites' servers in the 3D view.

**Say:** "This is passive capture with Scapy and Npcap: only headers are read, payloads are never stored, nothing is sent. Live and simulated data are never mixed — the system is in one mode at a time and every record carries its mode."

If Npcap is not installed, show the honest message *Packet capture is not available* with installation help and the *Use Simulation Lab instead* button — this is a designed behaviour, not an error.

---

## 9. Settings — 30 s

**Show:** detection thresholds per rule (e.g. port scan 10 ports / 5 s) with validation, alert cooldown, data retention, simulation defaults, theme (*Navy* or *Classic NetSentinel* — the original project's look), database information and the protected reset.

**Say:** "Thresholds trade off false positives against false negatives; changing them takes effect immediately in the running detectors."

---

## 10. Closing — 30 s

"NetSentinel Pro upgraded a simulated prototype into a working IDS platform: real passive capture, six rule-based detection modules with transparent scoring, persistence, a 3D visualisation, reports, and an honest Simulation Lab — tested with 67 automated backend tests, 88 frontend unit tests and a 26-check browser end-to-end test."

### If something fails during the demo
| Problem | Quick recovery |
|---|---|
| Dashboard shows *Backend offline* | Look at the Backend window; restart with `START_BACKEND.bat`. The dashboard reconnects by itself. |
| Live capture unavailable | Use the Simulation Lab (that is exactly what the fallback is for). |
| Scenario already running | Wait for it to finish or press **STOP SIMULATION**. |
| Too much old data | **Simulation Lab → Reset simulation data**. |
