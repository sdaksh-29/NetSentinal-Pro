/**
 * Pure state reducer for WebSocket messages (docs/API_REFERENCE.md → WebSocket /ws).
 *
 * `reduceMessage(state, msg)` returns a new state object, or the *same* object
 * when the message is ignored (unknown type, malformed payload, duplicate seq),
 * so subscribers are only notified about real changes.
 */
import { MODES } from '../lib/constants';
import { toMillis } from '../lib/format';

export const LIMITS = Object.freeze({ packets: 200, alerts: 200, series: 300 });

export function createInitialState() {
  return {
    connection: 'connecting', // 'connecting' | 'connected' | 'disconnected'
    connectedAt: null,
    reconnectAttempt: 0,
    nextRetryAt: null,
    synced: false, // snapshot received on the current connection
    everSynced: false,
    lastSeq: null,
    status: null, // MonitoringStatus
    stats: { LIVE: null, SIMULATION: null },
    series: { LIVE: [], SIMULATION: [] },
    topology: { LIVE: null, SIMULATION: null },
    alerts: [], // newest first (by detected_at), unique by id
    packets: [], // newest first, unique by id
    server: null, // { version, started_at, uptime_seconds, clients, receivedAt }
    resetVersion: 0,
    lastReset: null,
    alertVersion: 0,
  };
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isMode = (m) => MODES.includes(m);

function timeOf(item, field) {
  const ms = toMillis(item && item[field]);
  return Number.isNaN(ms) ? 0 : ms;
}

function compareAlerts(a, b) {
  const d = timeOf(b, 'detected_at') - timeOf(a, 'detected_at');
  if (d !== 0) return d;
  const ia = Number(a.id);
  const ib = Number(b.id);
  if (Number.isFinite(ia) && Number.isFinite(ib)) return ib - ia;
  return String(b.id).localeCompare(String(a.id));
}

function comparePackets(a, b) {
  const d = timeOf(b, 'ts') - timeOf(a, 'ts');
  if (d !== 0) return d;
  return String(b.id).localeCompare(String(a.id), undefined, { numeric: true });
}

/** Merge alerts into a list: replace by id (incoming wins), sort newest first, cap. */
export function mergeAlerts(existing, incoming, limit = LIMITS.alerts) {
  const byId = new Map();
  for (const a of existing) byId.set(a.id, a);
  for (const a of incoming) {
    if (isObj(a) && a.id != null) byId.set(a.id, a);
  }
  return Array.from(byId.values()).sort(compareAlerts).slice(0, limit);
}

/** Merge packet summaries: de-duplicate by id, newest first, cap. */
export function mergePackets(existing, incoming, limit = LIMITS.packets) {
  const byId = new Map();
  for (const p of existing) byId.set(p.id, p);
  for (const p of incoming) {
    if (isObj(p) && p.id != null && !byId.has(p.id)) byId.set(p.id, p);
  }
  return Array.from(byId.values()).sort(comparePackets).slice(0, limit);
}

function normalizeSeries(points, limit = LIMITS.series) {
  if (!Array.isArray(points)) return [];
  const valid = points.filter((p) => isObj(p) && !Number.isNaN(toMillis(p.t)));
  valid.sort((a, b) => toMillis(a.t) - toMillis(b.t));
  const out = [];
  for (const p of valid) {
    const last = out[out.length - 1];
    if (last && toMillis(last.t) === toMillis(p.t)) out[out.length - 1] = p;
    else out.push(p);
  }
  return out.slice(-limit);
}

/** Append one series point (ignores out-of-order points, replaces same-timestamp points). */
export function appendSeriesPoint(series, point, limit = LIMITS.series) {
  if (!isObj(point)) return series;
  const t = toMillis(point.t);
  if (Number.isNaN(t)) return series;
  const last = series[series.length - 1];
  if (last) {
    const lt = toMillis(last.t);
    if (t < lt) return series;
    if (t === lt) return [...series.slice(0, -1), point];
  }
  const next = [...series, point];
  return next.length > limit ? next.slice(next.length - limit) : next;
}

function stripSeries(stats) {
  if (!isObj(stats)) return null;
  const { series: _series, point: _point, ...rest } = stats;
  return rest;
}

/**
 * Normalise a topology message and annotate every edge with `activity` (0..1),
 * derived from how many packets crossed the edge since the previous update.
 */
export function annotateTopology(prev, next) {
  if (!isObj(next)) return prev ?? null;
  const nodes = Array.isArray(next.nodes) ? next.nodes.filter((n) => isObj(n) && n.id != null) : [];
  const nodeIds = new Set(nodes.map((n) => n.id));
  const prevPackets = new Map();
  if (prev && Array.isArray(prev.edges)) {
    for (const e of prev.edges) prevPackets.set(e.id, e.packets || 0);
  }
  const edges = (Array.isArray(next.edges) ? next.edges : [])
    .filter((e) => isObj(e) && nodeIds.has(e.source) && nodeIds.has(e.target))
    .map((e) => {
      const id = e.id ?? `${e.source}>${e.target}`;
      let activity = 0;
      if (e.active) {
        if (prevPackets.has(id)) {
          const delta = Math.max(0, (e.packets || 0) - prevPackets.get(id));
          activity = delta > 0 ? Math.min(1, 0.2 + Math.log10(1 + delta) / 3) : 0.12;
        } else {
          activity = 0.3;
        }
      }
      return { ...e, id, activity };
    });
  return { ...next, nodes, edges };
}

function clearMode(state, mode) {
  return {
    stats: { ...state.stats, [mode]: null },
    series: { ...state.series, [mode]: [] },
    topology: { ...state.topology, [mode]: null },
  };
}

/** Connection lifecycle transitions driven by the socket manager. */
export function reduceConnection(state, event, now = Date.now()) {
  switch (event.type) {
    case 'connecting':
      return { ...state, connection: 'connecting', nextRetryAt: null, reconnectAttempt: event.attempt ?? state.reconnectAttempt };
    case 'open':
      return { ...state, connection: 'connected', connectedAt: now, reconnectAttempt: 0, nextRetryAt: null, synced: false, lastSeq: null };
    case 'closed':
      return {
        ...state,
        connection: 'disconnected',
        synced: false,
        lastSeq: null,
        reconnectAttempt: event.attempt ?? state.reconnectAttempt,
        nextRetryAt: event.nextRetryAt ?? null,
      };
    default:
      return state;
  }
}

/** Apply one parsed server message. Returns the same state object if ignored. */
export function reduceMessage(state, msg, now = Date.now()) {
  if (!isObj(msg) || typeof msg.type !== 'string') return state;
  const seq = typeof msg.seq === 'number' && Number.isFinite(msg.seq) ? msg.seq : null;
  if (msg.type !== 'snapshot' && seq != null && state.lastSeq != null && seq <= state.lastSeq) {
    return state; // duplicate or out-of-order delivery
  }
  const next = applyMessage(state, msg, now);
  if (next === state) return state;
  return seq != null ? { ...next, lastSeq: seq } : next;
}

function applyMessage(state, msg, now) {
  const data = msg.data;
  switch (msg.type) {
    case 'snapshot': {
      if (!isObj(data)) return state;
      const stats = isObj(data.stats) ? data.stats : {};
      const topo = isObj(data.topology) ? data.topology : {};
      return {
        ...state,
        synced: true,
        everSynced: true,
        status: isObj(data.status) ? data.status : state.status,
        stats: { LIVE: stripSeries(stats.LIVE), SIMULATION: stripSeries(stats.SIMULATION) },
        series: {
          LIVE: normalizeSeries(stats.LIVE && stats.LIVE.series),
          SIMULATION: normalizeSeries(stats.SIMULATION && stats.SIMULATION.series),
        },
        topology: {
          LIVE: isObj(topo.LIVE) ? annotateTopology(null, { mode: 'LIVE', ...topo.LIVE }) : null,
          SIMULATION: isObj(topo.SIMULATION) ? annotateTopology(null, { mode: 'SIMULATION', ...topo.SIMULATION }) : null,
        },
        alerts: mergeAlerts([], Array.isArray(data.recent_alerts) ? data.recent_alerts : []),
        packets: mergePackets([], Array.isArray(data.recent_packets) ? data.recent_packets : []),
        server: isObj(data.server) ? { ...data.server, receivedAt: now } : state.server,
        alertVersion: state.alertVersion + 1,
      };
    }
    case 'stats': {
      if (!isObj(data) || !isMode(data.mode)) return state;
      const mode = data.mode;
      const prevStats = state.stats[mode];
      const newSession = prevStats && data.session_id != null && prevStats.session_id != null && prevStats.session_id !== data.session_id;
      const baseSeries = newSession ? [] : state.series[mode];
      const series = isObj(data.point) ? appendSeriesPoint(baseSeries, data.point) : baseSeries;
      return {
        ...state,
        stats: { ...state.stats, [mode]: stripSeries(data) },
        series: series === state.series[mode] ? state.series : { ...state.series, [mode]: series },
      };
    }
    case 'packets': {
      if (!isObj(data) || !Array.isArray(data.items)) return state;
      const items = data.items.map((p) => (isObj(p) && !p.mode && isMode(data.mode) ? { ...p, mode: data.mode } : p));
      const packets = mergePackets(state.packets, items);
      return { ...state, packets };
    }
    case 'topology': {
      if (!isObj(data) || !isMode(data.mode) || !Array.isArray(data.nodes)) return state;
      return { ...state, topology: { ...state.topology, [data.mode]: annotateTopology(state.topology[data.mode], data) } };
    }
    case 'device_new': {
      if (!isObj(data) || !isMode(data.mode) || !isObj(data.device) || data.device.id == null) return state;
      const mode = data.mode;
      const current = state.topology[mode] || { mode, nodes: [], edges: [], truncated: false, total_nodes: 0 };
      if (current.nodes.some((n) => n.id === data.device.id)) return state;
      return {
        ...state,
        topology: { ...state.topology, [mode]: { ...current, nodes: [...current.nodes, data.device] } },
      };
    }
    case 'alert':
    case 'alert_update': {
      if (!isObj(data) || data.id == null) return state;
      return { ...state, alerts: mergeAlerts(state.alerts, [data]), alertVersion: state.alertVersion + 1 };
    }
    case 'monitoring_status':
    case 'simulation_status': {
      if (!isObj(data) || typeof data.state !== 'string') return state;
      return { ...state, status: data };
    }
    case 'data_reset': {
      if (!isObj(data)) return state;
      const scope = data.scope;
      if (scope === 'all') {
        return {
          ...state,
          stats: { LIVE: null, SIMULATION: null },
          series: { LIVE: [], SIMULATION: [] },
          topology: { LIVE: null, SIMULATION: null },
          alerts: [],
          packets: [],
          resetVersion: state.resetVersion + 1,
          lastReset: { scope, at: now },
          alertVersion: state.alertVersion + 1,
        };
      }
      if (isMode(scope)) {
        return {
          ...state,
          ...clearMode(state, scope),
          alerts: state.alerts.filter((a) => a.mode !== scope),
          packets: state.packets.filter((p) => p.mode !== scope),
          resetVersion: state.resetVersion + 1,
          lastReset: { scope, at: now },
          alertVersion: state.alertVersion + 1,
        };
      }
      return state;
    }
    case 'heartbeat': {
      if (!isObj(data)) return state;
      return {
        ...state,
        server: {
          ...(state.server || {}),
          uptime_seconds: typeof data.uptime_seconds === 'number' ? data.uptime_seconds : state.server?.uptime_seconds,
          clients: data.clients ?? state.server?.clients,
          receivedAt: now,
        },
      };
    }
    default:
      return state; // pong and unknown types are ignored
  }
}
