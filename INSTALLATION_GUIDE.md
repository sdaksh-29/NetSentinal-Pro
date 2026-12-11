# NetSentinel Pro — Installation & Run Guide (Windows 10/11)

This guide takes you from the ZIP file to a running demo. The **Simulation Lab works without administrator rights and without Npcap**. Live packet capture is optional and needs Npcap.

---

## 1. Prerequisites

| Software | Version | Needed for | Download |
|---|---|---|---|
| Python | **3.12, 64-bit** (3.12.5 target; 3.10+ works) | Backend + pre-built dashboard — **the only requirement for the demo** | <https://www.python.org/downloads/> |
| Node.js + npm | 22 LTS or newer (Node 25.2.1 / npm 11 target) | *Optional* — only for frontend development (`START_FRONTEND.bat`, `RUN_PROJECT.bat dev`) | <https://nodejs.org> |
| Npcap | latest | *Optional* — only for live capture | <https://npcap.com> |
| A modern browser | Chrome / Edge / Firefox with hardware acceleration | 3D view (WebGL) | — |

> The ZIP already contains the **built dashboard** (`frontend\dist`) and the **Python packages for Windows / Python 3.12 64-bit** (`backend\wheels`). The first start therefore works offline. If your Python differs, the start script downloads the packages instead (internet needed once).

### Python
1. Run the installer and **tick "Add python.exe to PATH"** on the first screen.
2. Check in a new Command Prompt: `py -3.12 --version` (or `python --version`).
3. If typing `python` opens the Microsoft Store, either use the `py` launcher (the scripts do this automatically) or disable *Settings → Apps → Advanced app settings → App execution aliases → python.exe*.

### Node.js
1. Install Node.js (the default options are fine).
2. Check: `node -v` and `npm -v`.

> **Node 25 note:** the project uses Vite 8, which supports Node 20.19+, 22.12+ and newer releases including Node 25. If `npm install` reports engine or native-binary errors on a brand-new Node release, install **Node.js 22 LTS**, which is the most stable alternative, and run `START_FRONTEND.bat` again.

---

## 2. First run

1. Right-click `NetSentinel-Pro-Final.zip` → **Properties** → tick **Unblock** if that box is shown → **OK**. Then right-click the ZIP → **Extract All…** to a short local path without special characters, e.g. `C:\Projects` (this gives `C:\Projects\NetSentinel-Pro`).
   - Do not start the scripts from inside the ZIP preview window — extract first.
   - Prefer a folder that is not synchronised by OneDrive (Desktop and Documents often are).
2. Open the extracted `NetSentinel-Pro` folder and double-click **`RUN_PROJECT.bat`**. If Windows shows *"Windows protected your PC"*, click **More info → Run anyway** (the message appears because the files came from the internet).
   - It checks Python.
   - It opens a **"NetSentinel Pro - Backend"** window (`START_BACKEND.bat`): creates `backend\.venv`, installs the packages from `backend\wheels` (offline; falls back to the internet if your Python does not match), and starts NetSentinel Pro on <http://127.0.0.1:8000>.
   - It waits for the health check and opens the dashboard in your browser at <http://127.0.0.1:8000>.
3. The first run takes 1–3 minutes (package installation). Later runs start in seconds. Keep the Backend window open while using the dashboard.
4. To stop: **`STOP_PROJECT.bat`** (it asks the backend to end running sessions, then stops ports 8000 and 5173). Running a start script twice does **not** open duplicate servers — it detects the busy port.

### Development mode (optional, needs Node.js)
`RUN_PROJECT.bat dev` (or `START_BACKEND.bat` + `START_FRONTEND.bat`) additionally starts the Vite development server with hot reload at <http://127.0.0.1:5173>; `START_FRONTEND.bat` runs `npm install` on its first start (internet needed). After changing frontend code, `npm run build` updates the pre-built dashboard served on port 8000.

---

## 3. Demo without administrator rights (Simulation Lab)

1. Open **Simulation Lab** in the left menu.
2. Click **RUN DEMO SCENARIO** (≈ 70 s) or run a single scenario card.
3. The top bar shows **SIMULATION**; all generated data is labelled as synthetic.
4. Click **STOP SIMULATION** when done. "Reset simulation data" deletes only simulation records.

Speed (0.25×–5×) and seed (same seed → same event sequence) make the demonstration reproducible.

---

## 4. Live capture (optional)

### 4.1 Install Npcap
1. Download the installer from <https://npcap.com> and run it as administrator.
2. Recommended options:
   - ✅ *Install Npcap in WinPcap API-compatible Mode*
   - ⬜ *Restrict Npcap driver's access to Administrators only* — leave **unticked** so NetSentinel Pro can capture without running as administrator. If you tick it, you must start `START_BACKEND.bat` with **Run as administrator**.
   - ⬜ *Support raw 802.11 traffic* — not needed.
3. Restart the backend (`STOP_PROJECT.bat`, then `RUN_PROJECT.bat`). **Settings → Monitoring** and **Live Network** now show capture as *available*.

### 4.2 Start monitoring
1. **Live Network** → choose the interface that carries your traffic (usually *Wi-Fi* or *Ethernet*; the default-route interface is pre-selected).
2. Filter preset: *IP traffic* is a good default. Promiscuous mode stays **off** unless you have a reason and permission.
3. Tick **"I am authorised to monitor this network"** — only monitor your own computer/network or networks you have written permission for.
4. Click **Start Monitoring**. A red **CAPTURE ACTIVE** indicator appears; **Stop Monitoring** ends the session.
5. Browse a few websites — packets, protocols, devices and connections appear under **LIVE**.

What you will see: on Wi-Fi and switched networks a computer normally sees only its own traffic plus broadcast/multicast. That is expected and is the honest view of a host-based passive monitor.

### 4.3 Administrator rights
| Situation | Admin needed? |
|---|---|
| Simulation Lab | No |
| Live capture, Npcap installed with default options | No |
| Live capture, Npcap "restricted to Administrators" | Yes — run `START_BACKEND.bat` as administrator |
| Linux | `sudo` or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)` |

### 4.4 Firewall
- Both servers listen on **127.0.0.1 only**, so no inbound firewall rule is required and other computers cannot reach the dashboard.
- If Windows Defender Firewall asks about Python or Node.js, choosing **Cancel/Deny** is fine for local use.
- Passive capture does not send packets, so it does not need outbound rules either.

---

## 5. Configuration

Copy `.env.example` to `.env` (project root) to change ports, data folder, log level or operator name. Most runtime options (thresholds, retention, theme, simulation defaults) are in **Settings** and are stored in the database.

Data locations (created automatically):

| What | Where |
|---|---|
| SQLite database | `backend\data\netsentinel.db` |
| Generated PDF reports | `backend\data\reports\` |
| Logs | `backend\logs\netsentinel.log` |

Reset options: **Settings → Database → Reset database** (type `RESET`), or delete `backend\data\`.

---

## 6. Verifying the installation

```bat
cd backend
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
cd ..\frontend
npm test
```

Health check in the browser: <http://127.0.0.1:8000/api/health> — interactive API documentation: <http://127.0.0.1:8000/docs>.

The original command-line attack injector still works (synthetic events, localhost only):

```bat
cd backend
.venv\Scripts\python simulate_attack.py --type all
.venv\Scripts\python simulate_attack.py --scenario mixed
```

---

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| *"Windows protected your PC"* when starting a `.bat` file | Click **More info → Run anyway**. To avoid it, right-click the ZIP → Properties → **Unblock** before extracting. |
| `RUN_PROJECT.bat` says *"The project files were not found next to this script"* | The ZIP was not extracted (the script was started from the ZIP preview) — use **Extract All…** first, then run `RUN_PROJECT.bat` from the extracted folder. |
| `Python 3.12 was not found` | Install Python, tick *Add to PATH*, open a **new** terminal. The scripts try `py -3.12`, `py -3`, then `python`. |
| `pip install` fails | The bundled wheels fit Python 3.12 64-bit only; with another Python the script needs internet. Check the connection / proxy, delete `backend\.venv` and run `START_BACKEND.bat` again. |
| `npm install` fails or "Cannot find module @rollup/…" / "lightningcss" | Delete `frontend\node_modules` (and if needed `frontend\package-lock.json`), run `START_FRONTEND.bat` again. On a very new Node.js release, try Node 22 LTS. |
| Port 8000 or 5173 already in use | Run `STOP_PROJECT.bat`. If another program uses port 8000 (for example another local web server), close it and run `RUN_PROJECT.bat` again — the launcher detects this case and says so. Advanced: put `NETSENTINEL_PORT=8080` in a `.env` file in the project folder, start the backend manually with `backend\.venv\Scripts\python backend\run.py` and open http://127.0.0.1:8080 (the `.bat` launchers always use port 8000). |
| Dashboard says *Backend offline* | Look at the Backend window for errors; open <http://127.0.0.1:8000/api/health>. The dashboard reconnects automatically. |
| *Packet capture unavailable — Npcap not installed* | Install Npcap (section 4.1) and restart the backend. Use the Simulation Lab meanwhile. |
| *Permission denied* when starting capture | Npcap was installed in admin-only mode → run the backend as administrator, or reinstall Npcap without that option. |
| Capture runs but shows almost no packets | Choose the interface that has your IP address (Wi-Fi vs Ethernet vs VPN adapter); generate traffic by browsing. |
| 3D view is blank | Enable *hardware acceleration* in the browser settings; update the graphics driver; try Chrome/Edge. |
| PowerShell window flashes during start | Normal — the launcher uses PowerShell only to wait for the servers. |
| Antivirus warns about Npcap | Npcap is the standard capture driver used by Wireshark/Nmap; install it from npcap.com only. |

Linux/macOS: use the manual commands from the README; live capture needs root (or `setcap` on Linux / ChmodBPF on macOS).
