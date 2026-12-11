import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, buildQuery, fieldErrorsFrom, filenameFromDisposition, parseResponse, request } from './api';
import { normalizeBackendUrl, wsUrl } from './backendUrl';

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('buildQuery', () => {
  it('skips empty values and joins arrays', () => {
    expect(buildQuery({ mode: 'LIVE', search: '', page: 1, severity: ['HIGH', 'CRITICAL'], x: null, y: undefined, z: [] })).toBe(
      '?mode=LIVE&page=1&severity=HIGH%2CCRITICAL',
    );
    expect(buildQuery({})).toBe('');
    expect(buildQuery(undefined)).toBe('');
  });
});

describe('parseResponse — envelope handling', () => {
  it('unwraps success envelopes with meta', async () => {
    const res = jsonResponse(200, { success: true, data: [{ id: 1 }], meta: { page: 1, total: 1 } });
    await expect(parseResponse(res)).resolves.toEqual({ data: [{ id: 1 }], meta: { page: 1, total: 1 } });
  });

  it('throws ApiError with code/message/details from error envelopes', async () => {
    const res = jsonResponse(422, {
      success: false,
      error: { code: 'VALIDATION_ERROR', message: 'Invalid settings', details: [{ field: 'alerts.cooldown_seconds', message: 'must be >= 0' }] },
    });
    const err = await parseResponse(res).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe('VALIDATION_ERROR');
    expect(err.status).toBe(422);
    expect(err.message).toBe('Invalid settings');
    expect(fieldErrorsFrom(err)).toEqual({ 'alerts.cooldown_seconds': 'must be >= 0' });
  });

  it('maps capture errors with help details', async () => {
    const res = jsonResponse(503, {
      success: false,
      error: { code: 'CAPTURE_UNAVAILABLE', message: 'Npcap missing', details: { help: 'Install Npcap', fallback: 'simulation' } },
    });
    const err = await parseResponse(res).catch((e) => e);
    expect(err.code).toBe('CAPTURE_UNAVAILABLE');
    expect(err.details.fallback).toBe('simulation');
    expect(err.isUnreachable).toBe(false);
  });

  it('handles FastAPI default validation errors', async () => {
    const res = jsonResponse(422, { detail: [{ loc: ['body', 'speed'], msg: 'Input should be less than or equal to 5', type: 'x' }] });
    const err = await parseResponse(res).catch((e) => e);
    expect(err.code).toBe('VALIDATION_ERROR');
    expect(fieldErrorsFrom(err)).toEqual({ speed: 'Input should be less than or equal to 5' });
  });

  it('treats an empty 5xx (Vite proxy, backend down) as unreachable', async () => {
    const res = new Response('', { status: 500, headers: { 'Content-Type': 'text/plain' } });
    const err = await parseResponse(res).catch((e) => e);
    expect(err.code).toBe('BACKEND_UNREACHABLE');
    expect(err.isUnreachable).toBe(true);
  });

  it('rejects non-JSON success responses', async () => {
    const res = new Response('<html></html>', { status: 200, headers: { 'Content-Type': 'text/html' } });
    const err = await parseResponse(res).catch((e) => e);
    expect(err.code).toBe('BAD_RESPONSE');
  });

  it('returns raw JSON without an envelope (legacy /health)', async () => {
    const res = jsonResponse(200, { status: 'ok' });
    await expect(parseResponse(res)).resolves.toEqual({ data: { status: 'ok' }, meta: null });
  });
});

describe('request', () => {
  it('sends JSON bodies and query strings', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(200, { success: true, data: { ok: 1 } }));
    const out = await request('/api/threats/4', { method: 'PATCH', body: { status: 'RESOLVED' }, query: { a: 1 }, fetchImpl });
    expect(out.data).toEqual({ ok: 1 });
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe('/api/threats/4?a=1');
    expect(init.method).toBe('PATCH');
    expect(init.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body)).toEqual({ status: 'RESOLVED' });
  });

  it('wraps network failures as NETWORK_ERROR', async () => {
    const fetchImpl = vi.fn(async () => {
      throw new TypeError('Failed to fetch');
    });
    const err = await request('/api/health', { fetchImpl }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe('NETWORK_ERROR');
    expect(err.isUnreachable).toBe(true);
  });

  it('reports a timeout as TIMEOUT', async () => {
    const fetchImpl = (url, { signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
      });
    const err = await request('/api/health', { fetchImpl, timeoutMs: 10 }).catch((e) => e);
    expect(err.code).toBe('TIMEOUT');
  });

  it('re-throws caller aborts unchanged', async () => {
    const controller = new AbortController();
    const fetchImpl = (url, { signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
      });
    const p = request('/api/health', { fetchImpl, signal: controller.signal });
    controller.abort();
    const err = await p.catch((e) => e);
    expect(err.name).toBe('AbortError');
  });
});

describe('helpers', () => {
  it('parses Content-Disposition filenames', () => {
    expect(filenameFromDisposition('attachment; filename="threats.csv"')).toBe('threats.csv');
    expect(filenameFromDisposition("attachment; filename*=UTF-8''NSR%20report.pdf")).toBe('NSR report.pdf');
    expect(filenameFromDisposition('attachment; filename=plain.pdf')).toBe('plain.pdf');
    expect(filenameFromDisposition(null)).toBeNull();
  });

  it('validates backend URLs', () => {
    expect(normalizeBackendUrl('')).toEqual({ ok: true, value: '' });
    expect(normalizeBackendUrl(' http://127.0.0.1:8000/ ')).toEqual({ ok: true, value: 'http://127.0.0.1:8000' });
    expect(normalizeBackendUrl('ftp://x').ok).toBe(false);
    expect(normalizeBackendUrl('127.0.0.1:8000').ok).toBe(false);
    expect(normalizeBackendUrl('http://127.0.0.1:8000/api').ok).toBe(false);
  });

  it('derives the WebSocket URL', () => {
    expect(wsUrl('http://127.0.0.1:8000')).toBe('ws://127.0.0.1:8000/ws');
    expect(wsUrl('https://ids.lab:8443')).toBe('wss://ids.lab:8443/ws');
    expect(wsUrl('', { protocol: 'http:', host: '127.0.0.1:5173' })).toBe('ws://127.0.0.1:5173/ws');
  });
});
