/**
 * Backend health: GET /api/health polled every 10 s (and on WebSocket reconnect).
 */
import { api } from '../lib/api';
import { createStore, useStore } from './createStore';

export const HEALTH_POLL_MS = 10000;

export const healthStore = createStore({
  status: 'loading', // 'loading' | 'ok' | 'error'
  data: null, // last successful payload (kept for reference, never shown as "healthy" when failing)
  error: null,
  checkedAt: null,
  receivedAt: null, // local time of the last successful response (for uptime ticking)
  failures: 0,
});

let timer = null;
let inflight = null;

export function refreshHealth() {
  if (inflight) return inflight;
  inflight = api
    .health()
    .then(({ data }) => {
      const t = Date.now();
      healthStore.setState({ status: 'ok', data, error: null, checkedAt: t, receivedAt: t, failures: 0 });
      return data;
    })
    .catch((error) => {
      healthStore.setState((s) => ({ ...s, status: 'error', error, checkedAt: Date.now(), failures: s.failures + 1 }));
      return null;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

export function startHealthPolling() {
  if (timer) return;
  refreshHealth();
  timer = setInterval(refreshHealth, HEALTH_POLL_MS);
}

export function stopHealthPolling() {
  if (timer) clearInterval(timer);
  timer = null;
}

if (import.meta.hot) {
  import.meta.hot.dispose(() => stopHealthPolling());
}

export const useHealth = () => useStore(healthStore, (s) => s);
