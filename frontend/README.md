# NetSentinel Pro — Frontend

React 19 + Vite 8 dashboard for NetSentinel Pro: real-time intrusion detection, threat
intelligence and a 3D network topology (React Three Fiber). It talks to the FastAPI backend
described in [`../docs/API_REFERENCE.md`](../docs/API_REFERENCE.md).

## Requirements

* Node.js 20.19+ (tested with Node 24 on Linux; target Node 25 / npm 11 on Windows 10/11)
* The backend running on `http://127.0.0.1:8000`

## Commands

```bash
npm install        # or: npm ci   (uses package-lock.json)
npm run dev        # http://127.0.0.1:5173  (localhost only, strict port)
npm run build      # production build into dist/
npm run preview    # serve dist/ on http://127.0.0.1:4173 (same API/WS proxy)
npm run lint       # oxlint
npm test           # vitest unit tests (vitest run)
```

The dev and preview servers proxy `/api`, `/health`, `/inject` and the `/ws` WebSocket to
`http://127.0.0.1:8000`. To point the proxy elsewhere set `VITE_BACKEND_URL`, e.g.

```bash
# Linux/macOS
VITE_BACKEND_URL=http://127.0.0.1:9000 npm run dev
# Windows (cmd)
set VITE_BACKEND_URL=http://127.0.0.1:9000 && npm run dev
```

The browser code itself always uses relative URLs. An optional absolute backend URL can be set
per browser in **Settings → Backend connection** (stored in `localStorage`, used for REST and
WebSocket; the backend's CORS/Origin policy must allow the dashboard origin).

Fonts (Inter, JetBrains Mono) are bundled with `@fontsource` — the app works fully offline.

## Structure

```
src/
  main.jsx               fonts, CSS, bootApp() (starts the single WebSocket, health polling, settings), router
  App.jsx                routes (all pages lazy-loaded) inside the AppLayout shell
  index.css              Tailwind 4 + design tokens (navy theme, optional "classic" theme), component classes
  lib/                   pure helpers (unit tested)
    api.js               REST client: envelope parsing, ApiError, timeouts, downloads
    backendUrl.js        optional absolute backend URL (localStorage) → REST/WS URLs
    format.js            numbers, bytes, bps, durations, timestamps
    topologyLayout.js    stable tiered radial 3D layout (router/gateway → servers → clients → external)
    systemStatus.js      status pill / mode badge / health derivations (never green when disconnected)
    timeline.js          alert bucketing for the threat timeline
    validation.js        IP search, date range, CIDR, number validation
    settingsForm.js      settings ↔ form drafts, backend-matching ranges, payload builders
    constants.js, nav.js, themeColors.js
  store/                 tiny external stores consumed with useSyncExternalStore (no state library)
    wsManager.js         THE single WebSocket: back-off + jitter, ping/watchdog, stale-socket guard
    wsReducer.js         pure message reducer (snapshot resync, alert de-dupe, rolling buffers)
    wsStore.js           app singleton + hooks (useWs, useAlerts, useTopology, …)
    healthStore.js       GET /api/health every 10 s
    settingsStore.js     GET /api/settings (shared), cached UI prefs
    toastStore.js, notificationsStore.js, bootstrap.js (alert toasts / sound)
  hooks/                 useApiQuery, useReducedMotion, useUptime, useNow/useDebouncedValue, useModes
  scene/                 React Three Fiber scene (upgraded from the original NetSentinel)
    NetworkGraph.jsx     canvas, layout animation, camera rig, shockwave controller
    NetworkNode.jsx      typed shapes, status colours, glow, external halo, selection, hover
    ConnectionLine.jsx   edges with travelling packet pulses scaled by activity
    ShockwaveRing.jsx, NodeLabel.jsx, AmbientParticles.jsx, sceneUtils.js
  components/            layout (sidebar, top bar = upgraded StatusBar), ui kit, charts,
                         topology view + legend + node panel, EventLog (packet feed),
                         ThreatTimeline, ThreatFeed, SystemHealthPanel, drawers, settings editors
  pages/                 Overview, Live Network, Threat Intelligence, Threat History, Device Inventory,
                         Traffic Analytics, Simulation Lab, Reports, Settings, 404
```

## Data rules

* Every number comes from the REST API or the WebSocket; with no data the UI shows an empty state
  that links to Live Monitoring and the Simulation Lab.
* LIVE and SIMULATION data are always labelled; pages showing simulation data display the
  "SIMULATION MODE — synthetic events, not real network traffic" banner.
* The top-bar mode badge shows LIVE only while `status.live.active` is true.
