/**
 * The single, controlled WebSocket connection of the app.
 *
 * - one socket at a time; events from stale sockets are ignored (generation counter)
 * - idempotent start() → safe under React StrictMode double-mount / HMR
 * - exponential back-off with jitter (1 s → 15 s) on close/failure
 * - {"type":"ping"} every 20 s; no message for 35 s ⇒ dead connection ⇒ reconnect
 * - JSON parsed in try/catch; malformed / unknown messages are ignored
 * - state lives in a tiny external store consumed with useSyncExternalStore
 */
import { createInitialState, reduceConnection, reduceMessage } from './wsReducer';

export const PING_INTERVAL_MS = 20000;
export const DEAD_AFTER_MS = 35000;
export const WATCHDOG_INTERVAL_MS = 5000;
export const BACKOFF_BASE_MS = 1000;
export const BACKOFF_MAX_MS = 15000;

const OPEN = 1;

/** Exponential back-off with ±30 % jitter, clamped to [base, max]. */
export function backoffDelay(attempt, random = Math.random, base = BACKOFF_BASE_MS, max = BACKOFF_MAX_MS) {
  const exp = Math.min(max, base * 2 ** Math.max(0, attempt));
  const jitter = exp * 0.3 * (random() * 2 - 1);
  return Math.round(Math.min(max, Math.max(base, exp + jitter)));
}

export function createWsManager({
  getUrl,
  WebSocketImpl = typeof WebSocket !== 'undefined' ? WebSocket : undefined,
  now = () => Date.now(),
  timers = {
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (id) => clearTimeout(id),
    setInterval: (fn, ms) => setInterval(fn, ms),
    clearInterval: (id) => clearInterval(id),
  },
  random = Math.random,
} = {}) {
  let state = createInitialState();
  const listeners = new Set();
  const eventListeners = new Set();

  let started = false;
  let socket = null;
  let generation = 0;
  let attempt = 0;
  let reconnectTimer = null;
  let pingTimer = null;
  let watchdogTimer = null;
  let lastMessageAt = 0;

  const getState = () => state;

  function setState(next) {
    if (next === state) return;
    state = next;
    for (const l of Array.from(listeners)) l();
  }

  function subscribe(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  /** Discrete events (new alert, alert update, data reset, status change) for side effects like toasts. */
  function onEvent(listener) {
    eventListeners.add(listener);
    return () => eventListeners.delete(listener);
  }

  function emit(evt) {
    for (const l of Array.from(eventListeners)) {
      try {
        l(evt);
      } catch (err) {
        if (typeof console !== 'undefined') console.error('[NetSentinel] event listener failed', err);
      }
    }
  }

  function stopHeartbeat() {
    if (pingTimer != null) timers.clearInterval(pingTimer);
    if (watchdogTimer != null) timers.clearInterval(watchdogTimer);
    pingTimer = null;
    watchdogTimer = null;
  }

  function clearReconnect() {
    if (reconnectTimer != null) timers.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }

  function detach(ws) {
    if (!ws) return;
    ws.onopen = null;
    ws.onmessage = null;
    ws.onerror = null;
    ws.onclose = null;
  }

  /** Close the current socket (if any) and invalidate its handlers. */
  function dropSocket(code = 1000, reason = 'client closing') {
    const ws = socket;
    socket = null;
    generation += 1;
    stopHeartbeat();
    if (ws) {
      detach(ws);
      try {
        ws.close(code, reason);
      } catch {
        /* ignore */
      }
    }
  }

  function scheduleReconnect() {
    clearReconnect();
    if (!started) return;
    const delay = backoffDelay(attempt, random);
    attempt += 1;
    setState(reduceConnection(state, { type: 'closed', attempt, nextRetryAt: now() + delay }, now()));
    reconnectTimer = timers.setTimeout(() => {
      reconnectTimer = null;
      if (started) connect();
    }, delay);
  }

  function startHeartbeat() {
    stopHeartbeat();
    pingTimer = timers.setInterval(() => {
      send({ type: 'ping' });
    }, PING_INTERVAL_MS);
    watchdogTimer = timers.setInterval(() => {
      if (socket && now() - lastMessageAt > DEAD_AFTER_MS) {
        dropSocket(4000, 'heartbeat timeout');
        scheduleReconnect();
      }
    }, WATCHDOG_INTERVAL_MS);
  }

  function handleRaw(raw) {
    if (typeof raw !== 'string') return;
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return; // malformed JSON is ignored
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || typeof msg.type !== 'string') return;
    const prev = state;
    const next = reduceMessage(prev, msg, now());
    if (next === prev) return;
    setState(next);
    switch (msg.type) {
      case 'alert': {
        const isNew = !prev.alerts.some((a) => a.id === msg.data.id);
        emit({ type: 'alert', alert: msg.data, isNew });
        break;
      }
      case 'alert_update':
        emit({ type: 'alert_update', alert: msg.data });
        break;
      case 'data_reset':
        emit({ type: 'data_reset', scope: msg.data.scope });
        break;
      case 'monitoring_status':
      case 'simulation_status':
        emit({ type: msg.type, status: msg.data, previous: prev.status });
        break;
      case 'snapshot':
        emit({ type: 'snapshot' });
        break;
      default:
        break;
    }
  }

  function connect() {
    clearReconnect();
    dropSocket();
    if (!WebSocketImpl) {
      setState(reduceConnection(state, { type: 'closed', attempt, nextRetryAt: null }, now()));
      return;
    }
    const myGeneration = generation;
    setState(reduceConnection(state, { type: 'connecting', attempt }, now()));
    let ws;
    try {
      ws = new WebSocketImpl(getUrl());
    } catch {
      scheduleReconnect();
      return;
    }
    socket = ws;
    ws.onopen = () => {
      if (myGeneration !== generation) return;
      attempt = 0;
      lastMessageAt = now();
      setState(reduceConnection(state, { type: 'open' }, now()));
      startHeartbeat();
      emit({ type: 'open' });
    };
    ws.onmessage = (event) => {
      if (myGeneration !== generation) return;
      lastMessageAt = now();
      handleRaw(event && event.data);
    };
    ws.onerror = () => {
      /* the close event that follows triggers the reconnect */
    };
    ws.onclose = () => {
      if (myGeneration !== generation) return;
      socket = null;
      generation += 1;
      stopHeartbeat();
      detach(ws);
      emit({ type: 'close' });
      scheduleReconnect();
    };
  }

  function send(obj) {
    if (socket && socket.readyState === OPEN) {
      try {
        socket.send(JSON.stringify(obj));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /** Begin connecting (idempotent). */
  function start() {
    if (started) return;
    started = true;
    attempt = 0;
    connect();
  }

  /** Close the socket and stop reconnecting. */
  function stop() {
    started = false;
    clearReconnect();
    dropSocket();
    setState(reduceConnection(state, { type: 'closed', attempt: 0, nextRetryAt: null }, now()));
  }

  /** Reconnect immediately (e.g. backend URL changed or user pressed "Retry now"). */
  function reconnectNow() {
    started = true;
    attempt = 0;
    connect();
  }

  /**
   * Apply a MonitoringStatus returned by a REST call (start/stop) right away,
   * so the UI does not wait for the matching WebSocket message.
   */
  function applyStatus(status) {
    if (!status || typeof status !== 'object' || typeof status.state !== 'string') return;
    setState({ ...state, status });
  }

  return {
    getState,
    subscribe,
    onEvent,
    start,
    stop,
    reconnectNow,
    applyStatus,
    send,
    /** test hooks */
    _handleRaw: handleRaw,
    _isStarted: () => started,
  };
}
