/**
 * REST client for the NetSentinel Pro backend (docs/API_REFERENCE.md).
 *
 * Every endpoint answers with an envelope:
 *   success → {"success": true, "data": <payload>, "meta": {...}?}
 *   error   → {"success": false, "error": {"code", "message", "details"}}
 * `request()` unwraps it into `{ data, meta }` or throws an `ApiError`.
 */
import { httpUrl } from './backendUrl';

export class ApiError extends Error {
  constructor({ message, code = 'INTERNAL_ERROR', status = 0, details = null, cause } = {}) {
    super(message || 'Request failed');
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.details = details;
    if (cause) this.cause = cause;
  }

  /** True when the backend could not be reached at all (vs. an application error). */
  get isUnreachable() {
    return this.code === 'NETWORK_ERROR' || this.code === 'TIMEOUT' || this.code === 'BACKEND_UNREACHABLE';
  }
}

const STATUS_CODES = {
  400: 'VALIDATION_ERROR',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  409: 'CONFLICT',
  422: 'VALIDATION_ERROR',
  500: 'INTERNAL_ERROR',
  503: 'SERVICE_UNAVAILABLE',
};

const STATUS_MESSAGES = {
  400: 'The request was not valid.',
  403: 'This action is not allowed.',
  404: 'The requested resource was not found.',
  409: 'The request conflicts with the current state.',
  422: 'Some values are not valid.',
  500: 'The backend reported an internal error.',
  503: 'The service is temporarily unavailable.',
};

export const UNREACHABLE_MESSAGE =
  'Cannot reach the NetSentinel backend. Make sure it is running on http://127.0.0.1:8000 (or check Settings → Backend connection).';

/** Build "?a=1&b=x,y" from an object; skips null/undefined/''/[] values. */
export function buildQuery(params) {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, raw] of Object.entries(params)) {
    if (raw === undefined || raw === null || raw === '') continue;
    if (Array.isArray(raw)) {
      const items = raw.filter((v) => v !== undefined && v !== null && v !== '');
      if (items.length === 0) continue;
      search.set(key, items.join(','));
    } else {
      search.set(key, String(raw));
    }
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

function fastApiDetailToError(detail, status) {
  if (Array.isArray(detail)) {
    const details = detail.map((d) => ({
      field: Array.isArray(d.loc) ? d.loc.filter((p) => p !== 'body' && p !== 'query').join('.') : String(d.loc ?? ''),
      message: d.msg || String(d),
    }));
    return new ApiError({
      code: 'VALIDATION_ERROR',
      status,
      message: details[0]?.message ? `Invalid value: ${details[0].message}` : STATUS_MESSAGES[422],
      details,
    });
  }
  return new ApiError({
    code: STATUS_CODES[status] || 'INTERNAL_ERROR',
    status,
    message: typeof detail === 'string' ? detail : STATUS_MESSAGES[status] || 'Request failed',
  });
}

/** Turn a fetch Response into `{ data, meta }` or throw an ApiError. */
export async function parseResponse(response) {
  const status = response.status;
  const contentType = (response.headers && response.headers.get && response.headers.get('content-type')) || '';
  let body;
  let parsedJson = false;
  if (contentType.includes('json')) {
    try {
      body = await response.json();
      parsedJson = true;
    } catch {
      body = undefined;
    }
  } else {
    try {
      const text = await response.text();
      if (text && /^\s*[[{]/.test(text)) {
        body = JSON.parse(text);
        parsedJson = true;
      }
    } catch {
      body = undefined;
    }
  }

  if (parsedJson && body && typeof body === 'object' && !Array.isArray(body) && 'success' in body) {
    if (body.success === true && response.ok) {
      return { data: body.data ?? null, meta: body.meta ?? null };
    }
    const e = (body && body.error) || {};
    throw new ApiError({
      code: e.code || STATUS_CODES[status] || 'INTERNAL_ERROR',
      status,
      message: e.message || STATUS_MESSAGES[status] || 'Request failed',
      details: e.details ?? null,
    });
  }

  if (parsedJson && body && typeof body === 'object' && !Array.isArray(body) && 'detail' in body && !response.ok) {
    throw fastApiDetailToError(body.detail, status);
  }

  if (!response.ok) {
    if (!parsedJson && status >= 500) {
      // The Vite dev proxy answers with an empty 500/502/504 when the backend is down.
      throw new ApiError({ code: 'BACKEND_UNREACHABLE', status, message: UNREACHABLE_MESSAGE });
    }
    throw new ApiError({
      code: STATUS_CODES[status] || 'INTERNAL_ERROR',
      status,
      message: STATUS_MESSAGES[status] || `Request failed with HTTP ${status}`,
    });
  }

  if (!parsedJson) {
    throw new ApiError({ code: 'BAD_RESPONSE', status, message: 'The backend returned an unexpected (non-JSON) response.' });
  }
  // 2xx JSON without envelope (e.g. legacy /health) — return as-is.
  return { data: body, meta: null };
}

/**
 * Perform a request. Options: method, query, body, signal, timeoutMs, fetchImpl.
 * Caller-initiated aborts re-throw the original AbortError (so hooks can ignore them).
 */
export async function request(path, { method = 'GET', query, body, signal, timeoutMs = 15000, fetchImpl } = {}) {
  const doFetch = fetchImpl || globalThis.fetch;
  const url = httpUrl(path) + buildQuery(query);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  try {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await doFetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    return await parseResponse(res);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err && err.name === 'AbortError') {
      if (timedOut) {
        throw new ApiError({ code: 'TIMEOUT', message: 'The backend did not respond in time.', cause: err });
      }
      throw err;
    }
    throw new ApiError({ code: 'NETWORK_ERROR', message: UNREACHABLE_MESSAGE, cause: err });
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
}

export function isAbortError(err) {
  return Boolean(err && err.name === 'AbortError');
}

/** Map `details: [{field, message}]` to `{ field: message }`. */
export function fieldErrorsFrom(error) {
  const out = {};
  const details = error && error.details;
  if (Array.isArray(details)) {
    for (const d of details) {
      if (d && typeof d === 'object' && d.field) {
        if (!out[d.field]) out[d.field] = d.message || 'Invalid value';
      }
    }
  } else if (details && typeof details === 'object') {
    for (const [field, message] of Object.entries(details)) {
      if (typeof message === 'string') out[field] = message;
    }
  }
  return out;
}

/** Parse a Content-Disposition header into a filename. */
export function filenameFromDisposition(header) {
  if (!header) return null;
  const star = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/i.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''));
    } catch {
      /* fall through */
    }
  }
  const plain = /filename\s*=\s*("([^"]+)"|[^;]+)/i.exec(header);
  if (plain) return (plain[2] || plain[1]).trim();
  return null;
}

/** Download a file (CSV/PDF) through fetch so errors can be shown as toasts. */
export async function downloadFile(path, { query, fallbackName = 'download', fetchImpl } = {}) {
  const doFetch = fetchImpl || globalThis.fetch;
  const url = httpUrl(path) + buildQuery(query);
  let res;
  try {
    res = await doFetch(url, { headers: { Accept: '*/*' } });
  } catch (err) {
    throw new ApiError({ code: 'NETWORK_ERROR', message: UNREACHABLE_MESSAGE, cause: err });
  }
  if (!res.ok) {
    await parseResponse(res);
    throw new ApiError({ code: 'INTERNAL_ERROR', status: res.status, message: `Download failed (HTTP ${res.status})` });
  }
  const blob = await res.blob();
  const name = filenameFromDisposition(res.headers.get('content-disposition')) || fallbackName;
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = name;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 15000);
  return { name, size: blob.size };
}

const get = (path, query, opts) => request(path, { ...opts, query });
const send = (method) => (path, body, opts) => request(path, { ...opts, method, body });
const post = send('POST');
const put = send('PUT');
const patch = send('PATCH');

/** Endpoint helpers. Each returns `{ data, meta }`. */
export const api = {
  health: (opts) => get('/api/health', undefined, { timeoutMs: 8000, ...opts }),
  overview: (mode, opts) => get('/api/dashboard/overview', { mode }, opts),
  interfaces: (opts) => get('/api/network/interfaces', undefined, opts),
  startMonitoring: (body, opts) => post('/api/monitoring/start', body, { timeoutMs: 30000, ...opts }),
  stopMonitoring: (opts) => post('/api/monitoring/stop', {}, opts),
  monitoringStatus: (opts) => get('/api/monitoring/status', undefined, opts),
  trafficStatistics: (mode, opts) => get('/api/traffic/statistics', { mode }, opts),
  devices: (query, opts) => get('/api/devices', query, opts),
  device: (id, opts) => get(`/api/devices/${encodeURIComponent(id)}`, undefined, opts),
  events: (query, opts) => get('/api/events', query, opts),
  sessions: (query, opts) => get('/api/sessions', query, opts),
  threats: (query, opts) => get('/api/threats', query, opts),
  threat: (id, opts) => get(`/api/threats/${encodeURIComponent(id)}`, undefined, opts),
  updateThreat: (id, body, opts) => patch(`/api/threats/${encodeURIComponent(id)}`, body, opts),
  addThreatNote: (id, body, opts) => post(`/api/threats/${encodeURIComponent(id)}/notes`, body, opts),
  analyticsTraffic: (query, opts) => get('/api/analytics/traffic', query, opts),
  analyticsThreats: (query, opts) => get('/api/analytics/threats', query, opts),
  scenarios: (opts) => get('/api/simulation/scenarios', undefined, opts),
  simulationStatus: (opts) => get('/api/simulation/status', undefined, opts),
  startSimulation: (body, opts) => post('/api/simulation/start', body, opts),
  stopSimulation: (opts) => post('/api/simulation/stop', {}, opts),
  resetSimulation: (opts) => post('/api/simulation/reset', { confirm: true }, opts),
  reports: (query, opts) => get('/api/reports', query, opts),
  generateReport: (body, opts) => post('/api/reports/generate', body, { timeoutMs: 120000, ...opts }),
  settings: (opts) => get('/api/settings', undefined, opts),
  updateSettings: (body, opts) => put('/api/settings', body, opts),
  resetRules: (opts) => post('/api/settings/rules/reset', {}, opts),
  resetDatabase: (opts) => post('/api/database/reset', { confirm: 'RESET' }, opts),
};

export function downloadReport(report) {
  const path = report.download_url || `/api/reports/${encodeURIComponent(report.id)}/download`;
  return downloadFile(path, { fallbackName: `${report.id}.pdf` });
}

export function downloadCsv(kind, query) {
  const file = kind === 'events' ? 'events.csv' : 'threats.csv';
  return downloadFile(`/api/export/${file}`, { query, fallbackName: `netsentinel-${file}` });
}
