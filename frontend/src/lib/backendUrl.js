/**
 * Optional absolute backend URL (Settings → Backend connection).
 *
 * By default the app uses relative URLs ("/api/...", "/ws") which the Vite dev
 * server proxies to http://127.0.0.1:8000. Operators can store an absolute
 * backend origin in localStorage; it is then used for both REST and WebSocket.
 */

export const BACKEND_URL_KEY = 'netsentinel.backendUrl';

function storage() {
  try {
    return typeof window !== 'undefined' && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

/**
 * Validate and normalise a user-entered backend URL.
 * Returns { ok: true, value } with the origin (no trailing slash) or { ok: false, error }.
 * An empty string is valid and means "use relative URLs / dev proxy".
 */
export function normalizeBackendUrl(input) {
  const raw = (input ?? '').trim();
  if (raw === '') return { ok: true, value: '' };
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: 'Enter a full URL such as http://127.0.0.1:8000' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// or https:// URLs are supported' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'Credentials must not be embedded in the URL' };
  }
  if ((url.pathname && url.pathname !== '/') || url.search || url.hash) {
    return { ok: false, error: 'Enter only the origin (scheme, host and port) without a path' };
  }
  return { ok: true, value: url.origin };
}

export function getBackendUrl() {
  const s = storage();
  if (!s) return '';
  const stored = s.getItem(BACKEND_URL_KEY) || '';
  const parsed = normalizeBackendUrl(stored);
  return parsed.ok ? parsed.value : '';
}

export function setBackendUrl(value) {
  const s = storage();
  if (!s) return;
  const parsed = normalizeBackendUrl(value);
  if (!parsed.ok) throw new Error(parsed.error);
  if (parsed.value) s.setItem(BACKEND_URL_KEY, parsed.value);
  else s.removeItem(BACKEND_URL_KEY);
}

/** Absolute or relative HTTP URL for an API path ("/api/health"). */
export function httpUrl(path, base = getBackendUrl()) {
  const p = path.startsWith('/') ? path : `/${path}`;
  return base ? `${base}${p}` : p;
}

/** WebSocket URL for /ws based on the configured backend or the current page origin. */
export function wsUrl(base = getBackendUrl(), location = typeof window !== 'undefined' ? window.location : null) {
  if (base) {
    const u = new URL(base);
    const proto = u.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${u.host}/ws`;
  }
  if (!location) return 'ws://127.0.0.1:8000/ws';
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}/ws`;
}
