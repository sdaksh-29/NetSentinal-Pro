# NetSentinel Pro — Viva Questions & Answers

*Advanced Real-Time Network Intrusion Detection, Threat Intelligence and 3D Network Visualization Platform*

**How to use this file:** practise the pitch and the data-flow explanation until you can say them without notes. The answers below are deliberately short — say them in your own words. Every threshold and score comes from the code (`backend/app/rules.py`, `backend/app/scoring.py`) and every test number from the real test run in `docs/TEST_REPORT.md`. If you are unsure about something, say clearly what the system does **not** do — honesty always scores better than guessing.

**Sections:** [Start here](#start-here) · [1 Overview & architecture](#1-project-overview--architecture) · [2 Python](#2-python) · [3 FastAPI & REST](#3-fastapi--rest) · [4 WebSockets](#4-websockets) · [5 React & Vite](#5-react--vite) · [6 Three.js / R3F](#6-threejs--react-three-fiber) · [7 Networking basics](#7-networking-basics) · [8 IDS concepts](#8-intrusion-detection-concepts) · [9 Port scanning](#9-port-scanning) · [10 Brute force](#10-brute-force-patterns) · [11 SYN flood](#11-syn-flood) · [12 ICMP](#12-icmp) · [13 DNS](#13-dns) · [14 Exfiltration](#14-data-exfiltration-indicators) · [15 Threat scoring](#15-threat-scoring) · [16 False positives & tuning](#16-false-positives-false-negatives--threshold-tuning) · [17 Live vs simulated](#17-live-vs-simulated-monitoring) · [18 Privacy & ethics](#18-privacy--ethics) · [19 Database](#19-database) · [20 Reports](#20-reports) · [21 Testing](#21-testing) · [22 Limitations & future scope](#22-limitations--future-scope)

---

## Start here

### 1-minute project pitch

> "Our project is **NetSentinel Pro**, an advanced real-time network intrusion detection, threat intelligence and 3D network visualization platform. We started from an open-source prototype called NetSentinel, which only animated fake events and stored nothing, and turned it into a working educational IDS.
>
> In **LIVE** mode it passively captures packet *headers* with Scapy — it never reads payloads and never sends a single packet. In **SIMULATION** mode our Simulation Lab generates clearly labelled attack traffic that goes through the *same* detection engine, so we can demonstrate attacks safely and reproducibly.
>
> Six rule-based modules with fifteen rules detect port scans, brute-force patterns, suspicious outbound traffic, SYN floods, ICMP anomalies and DNS anomalies. Every alert gets a transparent risk score from 0 to 100 with a full breakdown — it is not a machine-learning guess. Alerts, devices and events are stored in SQLite, streamed live to a React dashboard with an interactive 3D network map, and exported as PDF and CSV reports.
>
> The project is backed by real tests: 67 backend tests on two Python versions, 88 frontend tests, and a browser end-to-end run that passed all 26 checks."

### How to explain the data flow

Say it as six steps (point at `docs/diagrams/system_architecture.png` while you talk):

1. **Source** — packets from the network interface (Scapy `AsyncSniffer`, LIVE), or synthetic events from the Simulation Lab and the original `simulate_attack.py` → `/inject` (SIMULATION).
2. **Normalise** — every packet or simulated event becomes a `NetworkEvent`: metadata only (IPs, ports, protocol, size, timestamp, TCP flags, ICMP type, DNS name and response code).
3. **Queue** — events go into an `asyncio` queue; the single `EventProcessor` takes them in batches and hands each one to the pipeline of its mode (LIVE or SIMULATION).
4. **Pipeline** — `TrafficStats` (packets/s, throughput, protocols) → `TopologyTracker` (devices, links, inferred roles) → `DetectionEngine` (modules A–F with sliding time windows).
5. **Alerts & storage** — findings are de-duplicated, aggregated and scored, then written to SQLite in batches together with notable events, device updates and 10-second traffic snapshots.
6. **Output** — the WebSocket `/ws` pushes alerts, statistics, packet samples and topology to the React dashboard; the REST API `/api/*` serves history, analytics, settings and the PDF/CSV reports from the database.

```text
Network interface ─(Scapy, headers only)─┐
Simulation Lab / simulate_attack.py ─────┴─► NetworkEvent ─► asyncio queue ─► EventProcessor
  ─► ModePipeline (LIVE | SIMULATION): TrafficStats ─► TopologyTracker ─► DetectionEngine A–F
  ─► alerts (risk score, de-dup) ─► SQLite (batched writes)
  ─► WebSocket /ws (push) ─► React dashboard + 3D view      REST /api/* ─► history, reports
```

**One-liner:** "Capture or simulate → convert to a NetworkEvent → statistics, topology and detection → score and store → push to the dashboard."

### Numbers worth remembering

| What | Value |
|---|---|
| Detection | 6 modules (A–F), 15 rules, 6 threat types |
| Port scan (default) | ≥ 10 distinct ports on one host from one source in 5 s |
| Severity bands | 0–39 LOW · 40–59 MEDIUM · 60–79 HIGH · 80–100 CRITICAL |
| Simulation Lab | 8 scenarios; RUN DEMO SCENARIO ≈ 70 s at 1×; default seed 42 |
| Database | SQLite + SQLAlchemy, 9 tables, WAL mode |
| Dashboard | 9 pages; backend `127.0.0.1:8000`, Vite dev server `127.0.0.1:5173` |
| Backend tests | 67 / 67 passed on Python 3.13 and 67 / 67 on Python 3.12 |
| Frontend | 88 / 88 Vitest tests, lint 0 warnings / 0 errors, build OK |
| Browser end-to-end | 26 / 26 checks passed; demo detected all 6 categories (13 alerts) |
| Live-capture self-test | PASS — 479 real packets analysed |

---

## 1. Project overview & architecture

**Q1. What is NetSentinel Pro?**
NetSentinel Pro is a network intrusion detection and visualisation platform. It watches network traffic — real traffic in LIVE mode or clearly labelled synthetic traffic in SIMULATION mode — detects suspicious patterns with explainable rules, gives each alert a transparent risk score, stores everything and shows it on a real-time dashboard with a 3D network map. It is an educational IDS built as a final-year project, not a replacement for enterprise products.

**Q2. What was the starting point, and what did you change?**
We started from an open-source prototype called NetSentinel (MIT licence). It only animated simulated events with three simple rules, stored nothing, and listed Scapy in its requirements without ever using it. We documented 14 issues — for example a missing `httpx` dependency, an exfiltration rule that could never fire, duplicate WebSocket connections and an open CORS policy — and fixed all of them. Then we added real passive capture, a 6-module / 15-rule detection engine, risk scoring, SQLite persistence, nine dashboard pages, reports, settings and automated tests, while keeping the original simulator, `ThreatDetector.analyze()`, `/inject`, `/health` and `simulate_attack.py` working.

**Q3. Explain the architecture.**
It has four layers. The presentation layer is a React 19 + Vite dashboard with one WebSocket connection, a REST client, charts and a React Three Fiber 3D view. The API layer is FastAPI on Uvicorn: REST endpoints under `/api`, the WebSocket `/ws` and the legacy `/health` and `/inject`. The core runtime holds the state machine (IDLE / LIVE / SIMULATION), the capture and simulation controllers, the event processor and one pipeline per mode, and the data layer is SQLite through SQLAlchemy plus a folder for generated PDF reports.

**Q4. Why did you choose this technology stack?**
Python has Scapy, the standard library for capturing and parsing packets, so the backend is Python. FastAPI gives asynchronous REST and WebSocket support, automatic validation and free API documentation. SQLite needs no database server, which matters on a college laptop. React with Vite gives a fast component-based UI, and React Three Fiber lets us build the Three.js 3D scene as React components.

**Q5. What are the main modules?**
Capture (passive Scapy sniffer), Simulation Lab (8 seeded scenarios), event processor, detection engine (modules A–F), risk scoring and alert management, storage (SQLite), the real-time WebSocket layer, the dashboard with 3D topology, threat investigation (notes, acknowledge, resolve) and reports (PDF and CSV). Settings and the device inventory support these modules.

**Q6. Which pages does the dashboard have?**
Nine pages: Overview, Live Network (3D topology), Threat Intelligence, Threat History, Device Inventory, Traffic Analytics, Simulation Lab, Reports and Settings, plus a "page not found" screen. Pages are lazy-loaded (code-split), and all of them share one WebSocket connection.

**Q7. What does "real-time" mean in your project?**
Events are processed as they arrive, and the backend *pushes* updates over the WebSocket instead of waiting for the browser to ask. New alerts are pushed as soon as they are stored, statistics every second, packet samples every half second and the topology every two seconds.

**Q8. How do you run the project on the evaluation laptop?**
Only Python 3.12 is needed for the demo. `RUN_PROJECT.bat` creates a virtual environment, installs the bundled packages from `backend\wheels` (works offline), starts the backend on `127.0.0.1:8000` and opens the pre-built dashboard, which the backend serves itself. Node.js is only needed for frontend development and Npcap only for live capture; `STOP_PROJECT.bat` stops everything.

**Q9. What is the system state machine?**
The system is always in exactly one state: IDLE, LIVE or SIMULATION. Starting live capture while a simulation runs, or the other way round, is refused with HTTP 409 Conflict, so live and simulated data are never mixed. When a session stops, the system returns to IDLE.

---

## 2. Python

**Q10. Why Python for the backend?**
Python has mature libraries for every part we needed: Scapy for packets, asyncio for concurrency, FastAPI for the API, SQLAlchemy for the database, pandas for analytics and ReportLab for PDFs. It is also easy to read and to test with pytest. Our target is Python 3.12 on Windows, and the test suite also passes on Python 3.13.

**Q11. What is asyncio and where do you use it?**
asyncio is Python's built-in framework for concurrency, with an event loop and `async`/`await`. We use it for the FastAPI server, WebSocket broadcasting, the event queue (`asyncio.Queue`), the simulation scenarios and background loops for broadcasting, draining captured packets and data retention. Blocking work such as database writes or starting the sniffer runs in a worker thread with `asyncio.to_thread`, so the event loop never freezes.

**Q12. Packet capture runs in a separate thread. How do you avoid race conditions?**
Scapy's `AsyncSniffer` runs in its own thread and only converts each packet into a `NetworkEvent` and appends it to a bounded buffer. The event loop drains that buffer into a queue with a single consumer, the `EventProcessor`. All database writes of a pipeline happen one after another from that processor loop, so in-memory state never races with persistence.

**Q13. What is a dataclass and where did you use it?**
A dataclass is a Python class whose constructor and helper methods are generated from typed fields. `NetworkEvent` is a dataclass with `slots=True`, which uses less memory per event. Rule definitions (`RuleDef`), detection findings and scenario descriptions are dataclasses too.

**Q14. How do you stop memory from growing without limit?**
Per-key detection state lives in LRU maps that evict the least recently used key (20,000 keys by default), and sliding windows are bounded deques. The capture buffer holds at most 200,000 events and the event queue 100,000. So even a flood from thousands of spoofed source addresses cannot exhaust memory.

**Q15. What is a virtual environment, and why do you bundle wheels?**
A virtual environment is an isolated Python installation for one project, so its package versions do not clash with other software. We bundle Windows wheels for Python 3.12 (64-bit) in `backend\wheels`, so the first start works even without internet in a college lab. If the Python version differs, the start script downloads the packages instead.

---

## 3. FastAPI & REST

**Q16. What is FastAPI?**
FastAPI is a modern asynchronous Python web framework. It validates requests with Pydantic models built from type hints, supports WebSockets natively and automatically generates interactive OpenAPI documentation, which we expose at `/docs`. It runs on Uvicorn, an ASGI server.

**Q17. What is REST? Give examples from your API.**
REST exposes resources as URLs and uses HTTP methods for actions: GET reads, POST creates or triggers, PUT replaces and PATCH partially updates. Examples: `GET /api/threats` lists alerts with filters and pagination, `PATCH /api/threats/{id}` acknowledges or resolves an alert, `POST /api/simulation/start` starts a scenario, `POST /api/reports/generate` creates a PDF and `PUT /api/settings` saves thresholds.

**Q18. What does a response look like, and how are errors returned?**
Every response uses one envelope: `{"success": true, "data": …, "meta": …}` on success, where `meta` carries pagination, and `{"success": false, "error": {"code", "message", "details"}}` on failure with the correct HTTP status. Error codes include `VALIDATION_ERROR` (422), `NOT_FOUND` (404), `CONFLICT` (409), `PERMISSION_DENIED` (403) and `CAPTURE_UNAVAILABLE` (503). The dashboard shows these messages to the user instead of crashing.

**Q19. How is input validated?**
Pydantic checks types and ranges before our code runs. For example, simulation speed must be 0.25–5.0, the seed 0–2,147,483,647 and the page size 1–200, and detection thresholds are checked against each rule's range (port-scan threshold 2–1000). Invalid input returns 422 with the exact field name, such as `rules.port_scan.distinct_ports.params.threshold`.

**Q20. What is CORS and how did you configure it?**
CORS is the browser mechanism that decides which websites may call an API from JavaScript. The original project allowed every origin (`*`) together with credentials; we restricted it to localhost / 127.0.0.1 origins, disabled credentials and limited the allowed methods and headers. The backend also listens only on 127.0.0.1, so other computers cannot reach it at all.

**Q21. When does your API return HTTP 409?**
409 Conflict means the request clashes with the current state of the system. Examples: starting live capture while a simulation runs, starting a second attack scenario while one is still in progress, resetting the database while monitoring is active, or an invalid alert status change (`INVALID_TRANSITION`).

---

## 4. WebSockets

**Q22. What is a WebSocket, and why not just poll the REST API?**
A WebSocket is a persistent, two-way connection that starts as an HTTP request and is then upgraded. The server can push data the moment something happens, with much less overhead and delay than polling every second. We use the WebSocket for live updates and REST for history, filters and actions.

**Q23. Which messages does `/ws` send?**
Every message has the form `{type, seq, ts, data}`. Right after connecting, the client receives a `snapshot` (status, statistics, topology, recent alerts and packets). After that it gets `stats` every second, `packets` every 0.5 s, `topology` every 2 s, `alert` and `alert_update` immediately, plus `device_new`, `monitoring_status`, `simulation_status`, `data_reset` and a `heartbeat` every 10 s.

**Q24. How do you handle disconnection and reconnection?**
The browser sends a ping every 20 s and treats the connection as dead if nothing arrives for 35 s. It reconnects with exponential back-off starting at 1 s and capped at 15 s, with a little random jitter. After reconnecting, the server sends a fresh snapshot, and sequence numbers and alert ids remove duplicates; meanwhile the dashboard honestly shows "Backend offline".

**Q25. How did you fix the duplicate WebSocket connections of the original project?**
The original React hook could open two sockets under React StrictMode, and an old socket could mark the status as disconnected while a new one was open. We moved the connection into one app-wide store outside the components: `start()` is idempotent, events from stale sockets are ignored, and components read the state with `useSyncExternalStore`. Unit tests cover these cases.

**Q26. Can another website connect to your WebSocket?**
No. The server checks the browser's `Origin` header and closes connections that do not come from localhost, 127.0.0.1 or a configured origin (close code 1008), which prevents cross-site WebSocket hijacking. Each client also has its own bounded send queue, so one slow browser can never block the others.

---

## 5. React & Vite

**Q27. What is React and why did you use it?**
React is a JavaScript library for building user interfaces from reusable components; when state changes, it efficiently updates only what is needed. We use React 19 with React Router for the nine pages, Recharts for charts and Lucide for icons.

**Q28. What is Vite?**
Vite is the build tool and development server for the frontend. In development it starts instantly and hot-reloads changes; for release, `npm run build` produces an optimised, code-split bundle in `frontend/dist`. The backend serves that folder, so the demo does not need Node.js at all.

**Q29. How is state managed in the frontend?**
Live data comes from a single WebSocket store: a pure reducer function applies each message (snapshot, alert, stats, topology…) and components subscribe through `useSyncExternalStore`. Page data from REST is loaded with a small `useApiQuery` hook. The reducer and the WebSocket manager have their own unit tests.

**Q30. How do you make sure the dashboard never shows fake numbers?**
Every metric comes from the backend, and when a value is missing the formatting helpers show a dash instead of inventing a number — a unit test checks this. The status light is green only when the health check succeeds and the WebSocket is connected, and the LIVE badge appears only while the sniffer is really running.

**Q31. How is the UI styled, and does it work offline?**
We use Tailwind CSS 4 with a dark-navy design system. Fonts are bundled with `@fontsource` (Inter and JetBrains Mono) instead of being loaded from an online font service, so the dashboard looks right in an offline lab. An optional "Classic" theme keeps the original project's green terminal look.

---

## 6. Three.js / React Three Fiber

**Q32. What are Three.js and React Three Fiber?**
Three.js is a JavaScript library that draws 3D graphics in the browser using WebGL. React Three Fiber (R3F) is a React renderer for Three.js, so a 3D scene is written as JSX components, and drei adds ready-made helpers such as orbit controls. We use them for the Live Network topology.

**Q33. What does the 3D view show?**
Every device is a node: the shape shows its type (router, gateway, server, client, unknown) and the colour shows its status — green normal, yellow suspicious, orange high, red critical, grey inactive. Links show travelling packet pulses and critical nodes emit shockwave rings. Clicking a node opens a panel with its IP, inferred role and the reason for it, first/last seen, traffic, peers and related alerts; there are also a legend, a reset-camera button and fullscreen.

**Q34. How is the layout calculated, and will it scale?**
The original used a fixed 12-node layout with an HTML label on every node. We compute a deterministic ring layout: routers and gateways in the centre, then rings by device tier, existing nodes keep their ring when a new node appears, and large tiers overflow onto extra rings. The server sends at most 60 nodes (the busiest plus all alert-related ones) and 150 edges, geometries are shared and shockwaves are rate-limited.

**Q35. Why a 3D view at all — isn't a table enough?**
The tables are still there (Device Inventory, Threat History), but the 3D map makes relationships visible at a glance. You immediately see which external host talks to which server and which nodes turn orange or red during an attack. It shows the *shape* of an attack, such as one source fanning out to many hosts in a sweep.

---

## 7. Networking basics

**Q36. Compare the OSI and TCP/IP models.**
OSI has seven layers: physical, data link, network, transport, session, presentation and application. TCP/IP has four: link (network access), internet, transport and application. NetSentinel Pro reads only headers of the internet layer (IP addresses) and the transport layer (ports, TCP flags), plus the DNS question name — never the application payload.

**Q37. What is a packet, and what do you extract from it?**
A packet is a unit of data made of headers (addresses and control information) and a payload (the actual content). We extract only metadata: timestamp, source and destination IP, ports, protocol, size, TCP flags, ICMP type/code and, for DNS, the query name, type and response code. The payload is never read or stored.

**Q38. What is a port? Name some well-known ports.**
A port is a 16-bit number (0–65535) that identifies a service on a host. Ports 0–1023 are "well-known" — 21 FTP, 22 SSH, 23 Telnet, 25 SMTP, 53 DNS, 80 HTTP, 443 HTTPS — and 3389 is RDP. Clients normally use temporary "ephemeral" source ports, typically 49152–65535.

**Q39. What is the difference between TCP and UDP?**
TCP is connection-oriented and reliable: it uses a handshake, sequence numbers, acknowledgements and retransmission (web, SSH). UDP is connectionless and lightweight, with no handshake and no delivery guarantee (DNS, NTP, streaming). That is why our port-scan rule counts SYN packets for TCP but, for UDP, counts packets to ports below 1024.

**Q40. Explain the TCP three-way handshake.**
The client sends SYN, the server answers SYN-ACK, and the client confirms with ACK — then the connection is established. A SYN flood sends huge numbers of SYNs and never sends the final ACK, leaving half-open connections. Our SYN-flood module tracks exactly this by pairing each SYN with the client's final ACK.

**Q41. What are TCP flags?**
Flags are control bits in the TCP header: SYN starts a connection, ACK acknowledges, FIN closes gracefully, RST aborts or rejects, PSH pushes data immediately and URG marks urgent data. Scapy shows them as letters such as `S`, `SA`, `A`, `PA`, `FA` and `R`. An open port answers a SYN with SYN-ACK and a closed port with RST — that difference is what port scanners rely on.

**Q42. How do you decide whether an address is internal or external?**
In LIVE mode the internal (monitored) networks are configurable in Settings; by default they are the private ranges 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16 plus link-local and IPv6 local ranges. In SIMULATION mode the internal network is the simulated LAN 192.168.1.0/24, so the attacker 10.0.0.66 counts as outside. This decides the traffic direction (inbound, outbound, internal), which the outbound rules and the "+10 external source" score factor depend on.

**Q43. What is promiscuous mode, and what can you see on Wi-Fi?**
In promiscuous mode the network card passes up every frame it sees, not only frames addressed to it; in our tool it is off by default. On switched or Wi-Fi networks a computer mostly sees its own traffic plus broadcast and multicast anyway. To monitor a whole network, the sensor would be connected to a mirror (SPAN) port or a network tap.

**Q44. What are Npcap and BPF?**
Npcap is the Windows packet-capture driver (the same one Wireshark and Nmap use); Scapy needs it to read packets on Windows, while Linux needs root or the `CAP_NET_RAW` capability. BPF (Berkeley Packet Filter) is a kernel-level filter language. We offer only safe presets — all, ip, tcp, udp, dns, icmp — and no free-form filter strings.

---

## 8. Intrusion detection concepts

**Q45. What is the difference between an IDS and an IPS?**
An IDS (Intrusion Detection System) monitors traffic and raises alerts; it is passive and does not interfere with the traffic. An IPS (Intrusion Prevention System) sits inline and can drop or block traffic automatically. NetSentinel Pro is an IDS: it never blocks or sends packets, it recommends defensive actions for a human to take.

**Q46. What is the difference between a NIDS and a HIDS?**
A NIDS analyses network packets at some point in the network; a HIDS runs on one host and analyses its logs, files and processes. NetSentinel Pro is network-based but runs on a single computer, so without a mirror port it mainly sees that computer's own traffic. The simulated SSH authentication log is a small host-style event source used by the brute-force rule.

**Q47. Signature-based vs anomaly-based detection — which one is yours?**
Signature-based detection matches known attack patterns, often specific bytes in the payload; it is precise but misses new attacks. Anomaly-based detection learns normal behaviour and flags deviations; it can catch new attacks but produces more false positives. Ours is rule-based *behavioural* detection — thresholds on counts, rates and distinct values in time windows — so it needs no payloads and also works when traffic is encrypted.

**Q48. What are Snort, Suricata and Zeek?**
Snort is the classic open-source signature-based IDS/IPS with its own rule language. Suricata is a multi-threaded IDS/IPS that supports Snort-style rules and adds deep protocol parsing. Zeek (formerly Bro) is a network security monitor that writes detailed connection and protocol logs and has a scripting language for behavioural detection. Our project is a much smaller educational tool focused on explainability, visualisation and honest simulation.

**Q49. What makes your detection "explainable"?**
Every alert stores the rule that fired, the observed value against the threshold and time window, evidence lines such as "17 distinct destination ports probed in 5 s (threshold 10)", the risk-score breakdown and recommended actions. The wording is careful — "pattern consistent with…", "requires verification" — and no host or domain is ever labelled malicious.

**Q50. How do sliding time windows work in your engine?**
For each key, for example (source, destination), the engine keeps the timestamps or values seen in the last N seconds. On every event it adds the new entry, drops entries older than the window and compares the count or distinct count with the threshold. It uses the event's own timestamp instead of the wall clock, so replayed or batched events are evaluated correctly and tests are deterministic.

**Q51. A long attack would create thousands of alerts. How do you prevent that?**
After a rule fires for a key, it is held back for one window unless the observed value doubles, which escalates the alert. Findings with the same key (rule, source, destination, scope) that arrive within the cooldown — 60 s by default — update the existing open alert instead of creating a new one. The occurrence count goes up, the highest value is kept and the score is recalculated.

---

## 9. Port scanning

**Q52. What is port scanning?**
Port scanning means probing many ports to find which services are open — usually the reconnaissance step before an attack. A vertical scan probes many ports on one host; a horizontal scan, or sweep, probes one port across many hosts.

**Q53. How exactly do you detect a port scan?**
Rule `port_scan.distinct_ports` fires when one source probes at least **10 distinct destination ports on one host within 5 seconds**. A probe is a TCP SYN without ACK, or a UDP packet to a port below 1024. Rule `port_scan.host_sweep` fires when one source probes the same port on at least 20 distinct internal hosts within 10 seconds; both rules have a base score of 50.

**Q54. Which scan types exist, and which do you catch?**
A SYN ("half-open") scan sends SYN and never completes the handshake, a connect scan completes it, UDP scans send UDP packets, and FIN, NULL and Xmas scans use unusual flag combinations. Our rule counts SYN probes and low-port UDP probes, so it catches SYN and connect scans because both start with a SYN. A very slow scan that stays below 10 ports in 5 seconds is not caught with the default threshold — a known limitation that a lower threshold or a longer window can address.

**Q55. How do you avoid flagging a busy server that replies to many clients?**
We only count connection attempts made by the source — SYN without ACK — so a server answering many clients on their ephemeral ports is not treated as a scanner. A test (`test_server_responses_to_many_ephemeral_ports_are_not_a_scan`) checks this. Another test checks that probes spread over a longer time do not trigger once the window has expired.

**Q56. Describe the port-scan scenario in the Simulation Lab.**
The host 10.0.0.66, outside the simulated LAN, sends SYN probes to 20 ports on web-srv-01 (192.168.1.10) in about 2.4 seconds — the original NetSentinel demo attack. The alert fires at 10 ports with 50 + 0 + 10 (external source) + 5 (server target) = 65, HIGH. When the count doubles to 20, the same alert escalates to 75.

---

## 10. Brute-force patterns

**Q57. What is a brute-force attack?**
It means repeatedly trying passwords — or leaked username/password lists — against a login service such as SSH, RDP or FTP until one works. It is noisy: many connection attempts and failed logins in a short time.

**Q58. How do you detect brute force without reading passwords?**
Rule `brute_force.auth_failures` fires on at least 5 authentication-failure events from one source against one service within 10 s (base 55); it needs an authentication event source such as the simulated SSH log. Rule `brute_force.repeated_connections` fires on at least 15 new TCP connections from one source to one login-service port — SSH 22, RDP 3389, FTP 21, Telnet 23, SMB 445, databases and others — within 60 s (base 45). Because traffic is usually encrypted, on live traffic this is only a connection-pattern indicator, and the evidence says so.

**Q59. Why don't many HTTPS connections trigger the brute-force rule?**
Port 443 is not in our list of authentication-service ports, and browsers normally open many HTTPS connections. A test checks that repeated connections to a login port fire while the same pattern to HTTPS does not. The simulated background traffic also uses database connection pools, as real applications do, so it creates no repeated SYNs to database ports.

**Q60. What does the system recommend after a brute-force alert?**
Check the service logs for failed logins from the source and enable account lockout or rate limiting (for example fail2ban). Use key-based authentication or MFA, restrict the service to trusted networks or a VPN, and block the source if the activity is not legitimate.

---

## 11. SYN flood

**Q61. What is a SYN flood?**
It is a denial-of-service attack that sends a huge number of TCP SYN packets — often from spoofed source addresses — and never completes the handshakes. The server keeps the half-open connections in its backlog until it can no longer accept real clients.

**Q62. How does your SYN-flood rule work?**
Rule `syn_flood.syn_rate` fires when at least **150 SYN packets reach one target within 5 s and at least 70 % of the handshakes are incomplete** (base score 60). The module remembers each SYN by source, source port, destination and destination port, and counts a completed handshake when the client's final ACK arrives; incomplete ratio = 1 − completed ÷ SYNs. A busy server whose handshakes complete is therefore not flagged, and a test checks that.

**Q63. Why do some SYN-flood alerts show "multiple sources"?**
In a distributed or spoofed flood there are many source addresses, so no single source is blamed. The evidence lists the number of distinct sources and the top sources. The source counts as external when more than half of the sources are outside the monitored network.

**Q64. How is the demo SYN flood scored, and how is it mitigated?**
The scenario sends about 780 SYNs from spoofed benchmark-range addresses (198.18.0.0/15) to web-srv-01 port 80 in about 3 s. The score is 60 (base) + 20 (more than four times the threshold) + 10 (external sources) + 5 (server target) + 5 (repeated at least 3 times) = 100, CRITICAL. Mitigations are SYN cookies, SYN rate limiting and, for large attacks, help from the upstream provider.

---

## 12. ICMP

**Q65. What is ICMP?**
ICMP (Internet Control Message Protocol) carries control and error messages for IP. Ping uses echo request (type 8) and echo reply (type 0); "destination unreachable" is type 3 and "time exceeded", used by traceroute, is type 11. ICMP has no ports.

**Q66. Which ICMP anomalies do you detect?**
`icmp.rate` fires on at least 50 ICMP requests from one source within 5 s — a ping burst (base 35). `icmp.sweep` fires when one source sends echo requests to at least 10 distinct hosts within 10 s — host discovery (base 40). Only *requests* are counted against the sender, so a victim's replies never make the victim look like the attacker.

**Q67. Can you show a real ICMP score from your screenshots?**
Yes — the ICMP burst alert in the threat-detail screenshot: 10.0.0.66 sent 200 ICMP requests within 5 s against a threshold of 50. The score is 35 (base) + 20 (4.0×, two doublings) + 10 (external source) + 5 (router target) + 5 (repeated 3 times) = 75, HIGH.

---

## 13. DNS

**Q68. How does DNS work?**
DNS translates domain names into IP addresses. A client sends a query, usually over UDP port 53, to a resolver, which answers with records such as A, AAAA, MX or TXT. The response code 0 means success (NOERROR) and 3 means the name does not exist (NXDOMAIN).

**Q69. What is DNS tunnelling, and how do you detect it?**
DNS tunnelling hides data inside DNS queries — for example by encoding stolen data in long random sub-domains of an attacker's domain — because DNS is rarely blocked. Rule `dns.long_query` fires on a query name of 80 or more characters or any label of 45 or more (base 40), `dns.unique_subdomains` fires when one host queries at least 25 distinct sub-domains of one parent domain within 60 s (base 45), and `dns.query_rate` fires on at least 80 queries from one host within 10 s (base 35). The alerts say "consistent with tunnelling — not proof", because some legitimate services also use long names.

**Q70. What are NXDOMAIN and DGA?**
NXDOMAIN is the DNS answer "this domain does not exist". Malware that uses a domain-generation algorithm (DGA) creates many pseudo-random domain names to find its command server, and most of them do not exist, so the infected host receives bursts of NXDOMAIN responses. Rule `dns.nxdomain_rate` fires on at least 20 NXDOMAIN responses to one host within 60 s (base 35); misconfiguration can cause this too, so it needs verification.

**Q71. You say you never read payloads — but you read DNS names?**
Yes, the DNS question name is the one application-layer field we keep, because DNS-anomaly detection is impossible without it. It is truncated to 255 characters, and no other payload bytes are read or stored. We state this openly in the README and the report.

**Q72. What does the DNS demo do?**
The workstation dev-laptop-sr sends 90 TXT queries with long random sub-domains of `tunnel-test.example`, then 25 look-ups of non-existent domains that return NXDOMAIN. The `.example` domain is reserved for documentation, so nothing real is involved.

---

## 14. Data exfiltration indicators

**Q73. What is data exfiltration?**
It is the unauthorised transfer of data out of an organisation. Examples are uploading a database dump to an attacker's server, or malware regularly "phoning home" to a command-and-control server.

**Q74. Which exfiltration indicators do you detect?**
Module C has four rules, applied only to traffic from an internal host to an external host: outbound volume of at least 50 MB within 60 s (base 45), a single transfer or flow of at least 50 MB (base 45), at least 100 distinct external destinations within 60 s (base 35), and at least 20 connections to the same external host on an uncommon port within 300 s — a beacon-like pattern (base 40). Internal transfers such as a database-to-NAS backup are not flagged, and a test checks that.

**Q75. Why do you call them "indicators" and not "data theft"?**
We see only metadata, not content, and big uploads such as backups or cloud sync can be completely legitimate. So the alert says "indicator only — not confirmed data theft" and recommends checking with the device owner and the reputation of the destination.

**Q76. What is beaconing, and how does the demo show it?**
Beaconing is malware contacting its command server again and again in a regular rhythm; our evidence shows the number of connections and the average interval between them. In the demo, the NAS uploads about 60 MB to 203.0.113.50 in 8 s, and then the IoT thermostat opens 24 connections to 198.51.100.23 on the uncommon port 4444.

---

## 15. Threat scoring

**Q77. How is the risk score calculated?**
**Risk score = base score of the rule + intensity (+10 for every doubling of the threshold, at most +30) + 10 if the source is outside the monitored network + 5 if the target is a server, router or gateway + 5 if the pattern repeated at least 3 times.** The total is capped to 0–100 and mapped to a severity: **0–39 LOW, 40–59 MEDIUM, 60–79 HIGH, 80–100 CRITICAL**. Every alert stores its full breakdown table.

**Q78. Explain the intensity factor with an example.**
Intensity is 10 points for every complete doubling of the threshold, with a maximum of 30. 17 ports against a threshold of 10 is 1.7× — no doubling, so 0 points; 20 against 10 is 2× — +10. 620 SYNs against 150 is 4.1× — two doublings, +20 — and eight times the threshold or more gives the maximum of +30.

**Q79. Is the score a machine-learning probability?**
No. It is a transparent, rule-based score — the sum of a few factors that are each explained on screen. It does not claim a probability that something is malicious; it ranks alerts so the analyst knows what to check first.

**Q80. Why these particular weights?**
Base scores reflect the typical impact of a pattern: a SYN flood (60) directly threatens availability, while contacting many destinations (35) is a weak indicator on its own. An external source and a critical target raise urgency, and repetition shows persistence. The numbers are deliberately simple so each one can be explained in a sentence, and base scores and thresholds can be changed in Settings.

**Q81. Walk us through the brute-force scores from your demo.**
The repeated SSH connections from 10.0.0.66 to web-srv-01 (16 against a threshold of 15) scored 45 + 0 + 10 + 5 = 60, HIGH. The failed SSH logins first scored 55 + 0 + 10 + 5 = 70 (HIGH) at 5 failures, and the same alert escalated to 80 (CRITICAL) when the failures doubled to 10. Both values are visible in the Overview screenshot.

**Q82. Can the severity of an alert go down?**
When findings are aggregated, the stored score only goes up — the highest value is kept. What changes is the workflow status: an analyst can acknowledge, resolve or reopen an alert. Once a node's alerts are resolved, or older than the status window (60 minutes by default), its colour in the 3D view returns to normal.

---

## 16. False positives, false negatives & threshold tuning

**Q83. What are false positives and false negatives?**
A false positive is an alert for harmless activity — for example an authorised vulnerability scan flagged as a port scan. A false negative is a missed attack — for example a very slow scan that stays below the threshold. True positives are correctly detected attacks and true negatives are normal traffic correctly ignored; precision = TP ÷ (TP + FP) and recall (detection rate) = TP ÷ (TP + FN).

**Q84. How do thresholds affect them?**
A lower threshold makes a rule more sensitive: fewer false negatives, but more false positives and alert fatigue. A higher threshold gives fewer false positives but can miss attacks. All 15 rules can be tuned or disabled in Settings → Detection; values are validated, take effect immediately in the running detectors, and "reset to defaults" restores the original values.

**Q85. How did you check that normal traffic does not raise alerts?**
A test runs the realistic background generator — web and API sessions, pooled database queries, DNS, NTP, health-check pings, backups, mail and SSH logins — for five virtual minutes and requires zero alerts with the default thresholds. Other negative tests check that server replies are not scans, completed handshakes are not floods, internal transfers are not exfiltration, HTTPS is not brute force and normal DNS is not anomalous. The simulation speed setting also accelerates only the attack phases, so faster demos do not create false positives.

**Q86. How would you tune the system for a real network?**
First set the internal networks correctly in Settings, then run live monitoring for a baseline period and see which rules fire on known-good activity such as backup servers or monitoring tools. Raise those thresholds or disable rules that do not fit the environment, and keep analyst verification for every alert. Allow-lists and per-device baselines are part of our future scope.

---

## 17. Live vs simulated monitoring

**Q87. Why are there two modes?**
Live capture proves the system works on real packets, but it needs Npcap or administrator rights, and launching real attacks in an evaluation hall would be unethical and possibly illegal. The Simulation Lab lets us demonstrate all six threat categories safely, offline, reproducibly and without special permissions.

**Q88. Why are the modes separated so strictly?**
If simulated alerts could mix with real ones, nobody could trust the results. So the system is in exactly one state at a time and refuses conflicting requests with 409; each mode has its own statistics, topology and detector state; and every event, alert, device, session, snapshot and report carries its mode. The dashboard shows a permanent mode badge and a "SIMULATION — synthetic events" banner, and "Reset simulation data" deletes only simulation records.

**Q89. Isn't the Simulation Lab just a fake animation?**
No. It does not create alerts — it generates packet metadata in exactly the same `NetworkEvent` format as the live sniffer (SYN probes, handshakes, DNS queries, ICMP) and feeds it into the same pipeline and detection engine. If a rule did not work, no alert would appear, and tests check that each scenario triggers exactly its expected detections. The data is labelled SIMULATION everywhere, uses only lab or reserved addresses (192.168.1.x, 10.0.0.66, 203.0.113.x, 198.51.100.x, 198.18.x), and nothing is ever sent on the network.

**Q90. What are the eight scenarios?**
Normal network activity (continuous background traffic that should raise nothing), port scan, brute force, suspicious outbound, SYN flood, DNS anomaly, ICMP anomaly, and the mixed "RUN DEMO SCENARIO", which runs all six attack categories in about 70 seconds at 1× speed. An "Expected vs detected" checklist shows the result live.

**Q91. What do "seed" and "speed" mean?**
The seed initialises the random-number generator: the same seed (42 by default) produces the same event sequence, so demos and tests are reproducible — a test checks exactly this. Speed (0.25× to 5×) changes how fast the attack phases run, while background traffic is deliberately not accelerated.

**Q92. How do you know live capture really works?**
Our live-capture self-test (`backend/tools/live_capture_selftest.py`) starts a real capture, generates local traffic and checks that the packets flow through the whole pipeline. It passed with 479 real packets analysed in an isolated Linux container on the loopback interface; on the Windows laptop the same script is run with Npcap installed. If capture is not possible, the API explains why — Npcap missing or no privileges — and the UI offers the Simulation Lab instead.

---

## 18. Privacy & ethics

**Q93. What data do you capture?**
Only header metadata: timestamp, IP addresses, ports, protocol, size, TCP flags, ICMP type/code and the DNS query name, type and response code. Payloads, passwords, cookies, tokens and message contents are never read or stored; the sniffer runs with `store=False`, so each packet is discarded right after parsing. A unit test checks that payload bytes never end up in an event.

**Q94. Is monitoring a network legal and ethical?**
Only if you own the network or have written permission to monitor it. The UI requires ticking "I am authorised to monitor this network", and the API refuses to start capture without it (422 `CONFIRMATION_REQUIRED`). Promiscuous mode is off by default and only safe capture-filter presets are offered.

**Q95. Does the tool ever send packets or attack anything?**
No. There is no packet injection, spoofing, scanning or ARP manipulation anywhere in the code — capture is purely passive. The Simulation Lab creates Python objects inside the program, not network packets.

**Q96. How is the application itself protected?**
The backend and dashboard listen on 127.0.0.1 only, so other computers on the LAN cannot reach them. CORS and WebSocket origins are restricted to localhost, and the legacy `/inject` endpoint accepts loopback clients only and labels everything SIMULATION. Inputs are validated, SQL is parameterised through SQLAlchemy, report file paths are checked, CSV cells are protected against formula injection, and there are no secrets in the code.

**Q97. Why are devices identified only by IP address?**
We never claim a MAC address, host name or identity that we cannot actually see or verify. For live traffic the device role is inferred from behaviour and the basis is shown — for example "responded to connections on port 443" or "default gateway in the operating-system routing table". Simulated devices get their names from the simulation profile.

---

## 19. Database

**Q98. Why SQLite?**
SQLite is a serverless, file-based database with ACID transactions — nothing to install or configure, which is ideal for a demo laptop. It is fast enough for a single-user tool because we write in batches, and the whole database is one file (`backend/data/netsentinel.db`).

**Q99. What is SQLAlchemy and why use an ORM?**
SQLAlchemy 2.x maps Python classes to database tables. Queries are built and parameterised by the library, which prevents SQL injection. The code is not tied to SQLite, so moving to PostgreSQL later would be straightforward.

**Q100. Name the nine tables.**
`monitoring_sessions`, `devices`, `network_events`, `threat_alerts`, `investigation_notes`, `detection_rules`, `application_settings`, `traffic_snapshots` and `reports`. Sessions own events and alerts, alerts own investigation notes, and each device is unique per mode and IP address.

**Q101. What is WAL mode, and which other database settings do you use?**
In write-ahead logging (WAL) mode, changes are first appended to a separate log file, so readers (the API) do not block the writer (the event processor) and vice versa. We also enable foreign keys, use `synchronous=NORMAL` and a 10-second busy timeout, and track the schema version with `PRAGMA user_version`. Schema creation is idempotent, and a test checks that.

**Q102. Do you store every packet?**
No. Every packet updates the in-memory statistics, but only notable events are stored: TCP connection attempts, DNS queries and NXDOMAIN responses, ICMP, the first packet of UDP flows and authentication or transfer events, limited to 200 stored events per second. Traffic is also summarised every 10 seconds into `traffic_snapshots` for charts and reports. Retention is configurable — by default events are kept 7 days (at most 200,000 rows) and alerts 90 days.

**Q103. How are the reset functions protected?**
"Reset database" in Settings requires typing `RESET` exactly — otherwise the API returns 422 — and it is refused while monitoring or a simulation is running. It keeps settings and rules. "Reset simulation data" deletes only SIMULATION records, and a test checks that live data survives.

---

## 20. Reports

**Q104. Which reports can be generated?**
PDF security reports built with ReportLab — daily, per session or for a custom date range — plus CSV exports of threats (with the same filters as Threat History) and of events. Each PDF has a report ID such as `NSR-20261122-…`, the mode and data source, session details, an executive summary, severity and category breakdowns with charts, top suspicious IPs, alert evidence, recommended actions and a conclusion.

**Q105. What happens if there is no data for the selected period?**
The PDF is still generated, but it clearly states "No data is available for the selected period" instead of showing invented statistics. A backend test checks both the normal report and this no-data case.

**Q106. What is CSV formula injection, and how do you prevent it?**
If a cell begins with `=`, `+`, `-` or `@`, spreadsheet programs may execute it as a formula, which can be abused. We prefix such cells with an apostrophe so they are shown as plain text, and a unit test checks it.

**Q107. Why generate PDFs on the server instead of printing the dashboard?**
The report is built from database records, so it is complete, consistent, reproducible and works offline. ReportLab draws the charts itself, so no extra plotting library is needed. Daily reports cover the operator's local calendar day (a test checks this), and times inside the PDF are shown in UTC.

---

## 21. Testing

**Q108. How did you test the project?**
On four levels: backend pytest tests (unit, API, WebSocket and persistence), frontend Vitest unit tests with linting (oxlint) and a production build, browser end-to-end checks in headless Chrome, and a live-capture self-test with real packets. Only results of tests that were actually executed are reported, in `docs/TEST_REPORT.md`.

**Q109. What were the results?**
Backend: **67 of 67 tests passed on Python 3.13** (development) and **67 of 67 on Python 3.12** (the target version). Frontend: **88 of 88 Vitest tests passed**, lint found 0 warnings and 0 errors, and the production build succeeded. The browser end-to-end run passed **26 of 26 checks** with no console errors during normal operation, the demo scenario detected **all 6 threat categories (13 alerts)**, and the live-capture self-test **passed with 479 real packets**.

**Q110. Give examples of important tests.**
For detection: `test_port_scan_fires_exactly_at_threshold_with_evidence`, `test_port_scan_escalates_only_when_intensity_doubles`, `test_normal_background_traffic_raises_no_alerts` and `test_each_scenario_triggers_its_expected_detections` (all seven attack scenarios). For privacy, security and reliability: `test_payload_is_never_kept`, `test_websocket_rejects_foreign_origins`, `test_threat_history_persists_after_restart`, `test_risk_score_is_transparent_sum_of_factors` and `test_csv_formula_injection_is_neutralised`.

**Q111. What do the browser end-to-end checks cover?**
They start the backend and the dashboard, check the empty states before any data, run the demo scenario and verify that all six categories are detected and stored. They open an alert with its evidence and score breakdown, acknowledge it with a note, search by IP, generate and download a PDF and export CSV. Finally they stop the simulation, check the "capture unavailable" explanation, and stop and restart the backend to verify the offline banner, automatic reconnection and that the threat history survives.

**Q112. How did you make the detection tests deterministic?**
Detection uses event timestamps instead of the wall clock, scenarios use a fixed random seed, and the capture parser is tested with crafted Scapy packets offline, without any network access. So the same input always produces the same alerts.

**Q113. What has not been verified yet?**
The Windows `.bat` scripts and Npcap capture were not executed in the development environment, which runs Linux — they must be checked once on the Windows laptop with `RUN_PROJECT.bat` and the live-capture self-test. We also have no large-scale performance benchmark on a busy network and no evaluation against public labelled datasets; both are future work.

---

## 22. Limitations & future scope

**Q114. What are the main limitations?**
Encrypted traffic is not inspected, so live brute-force detection is only a connection-pattern indicator. Rule-based detection can produce false positives and false negatives, so every alert needs analyst verification. Live capture needs Npcap or administrator/root rights, and on switched or Wi-Fi networks a computer mostly sees its own traffic. It is a single-user tool on localhost with SQLite and no login, and it does not replace enterprise IDS/IPS products such as Suricata or Zeek.

**Q115. What is the future scope?**
Machine-learning anomaly detection with per-device baselines to complement the rules, threat-intelligence feeds for IP and domain reputation, and allow-lists to reduce false positives. Distributed sensors on mirror ports could feed a central server with PostgreSQL. We would also add user login with roles and HTTPS, e-mail notifications, export to a SIEM, optional firewall integration (IPS mode), PCAP file import, and evaluation on public datasets such as CIC-IDS2017 and UNSW-NB15.

**Q116. Why didn't you use machine learning?**
We had no labelled data from our own network, and a machine-learning probability is hard to verify and to explain — yet an analyst needs exactly that explanation during an incident. Transparent rules can be tested deterministically and explained line by line, so we chose them for this project. Machine learning is future scope, as a complement to the rules rather than a replacement.

**Q117. What were the biggest challenges?**
Making real capture reliable across operating systems: Npcap and permissions, loading Scapy's protocol layers before sniffing, duplicate packets on the Linux loopback interface and stopping the sniffer cleanly. Other challenges were preventing alert floods with aggregation and escalation, keeping background traffic free of false positives, writing WebSocket reconnect logic that is safe under React StrictMode, and keeping LIVE and SIMULATION data separate from end to end.

---

*Tip for the viva: when you answer a detection question, use the same three-part pattern every time — **what the attack is**, **which rule and threshold detects it**, and **what the alert shows** (evidence, score, recommended actions).*
