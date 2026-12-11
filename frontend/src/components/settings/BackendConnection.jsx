import { useState } from 'react';
import { Activity, CheckCircle2, Plug, RotateCcw, Save, XCircle } from 'lucide-react';
import { ApiError, parseResponse } from '../../lib/api';
import { getBackendUrl, normalizeBackendUrl, setBackendUrl } from '../../lib/backendUrl';
import { formatUptime } from '../../lib/format';
import { refreshHealth } from '../../store/healthStore';
import { refreshSettings } from '../../store/settingsStore';
import { toast } from '../../store/toastStore';
import { wsManager } from '../../store/wsStore';
import { Button } from '../ui/Button';
import { Field } from '../ui/Form';

async function testHealth(base) {
  const url = `${base || ''}/api/health`;
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(url, { signal: controller.signal, headers: { Accept: 'application/json' } });
    const { data } = await parseResponse(res);
    return { ok: true, data, ms: Math.round(performance.now() - started) };
  } catch (err) {
    const message =
      err instanceof ApiError
        ? err.message
        : err && err.name === 'AbortError'
          ? 'No answer within 6 s.'
          : base
            ? 'Request failed — the backend is not reachable at this URL, or it blocked the request (CORS only allows the dashboard origin).'
            : 'Request failed — is the backend running on 127.0.0.1:8000?';
    return { ok: false, message };
  } finally {
    clearTimeout(timer);
  }
}

/** Settings → Backend connection: optional absolute backend URL stored in localStorage. */
export default function BackendConnection() {
  const current = getBackendUrl();
  const [value, setValue] = useState(current);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  const [testing, setTesting] = useState(false);

  function validate() {
    const parsed = normalizeBackendUrl(value);
    setError(parsed.ok ? null : parsed.error);
    return parsed;
  }

  async function test() {
    const parsed = validate();
    if (!parsed.ok) return;
    setTesting(true);
    setResult(null);
    const r = await testHealth(parsed.value);
    setResult(r);
    setTesting(false);
    if (r.ok) toast.success('Connection OK', `Backend v${r.data?.version ?? '?'} answered in ${r.ms} ms.`);
    else toast.error('Connection failed', r.message);
  }

  function apply(nextValue) {
    try {
      setBackendUrl(nextValue);
    } catch (err) {
      setError(err.message);
      return;
    }
    setValue(nextValue);
    wsManager.reconnectNow();
    refreshHealth();
    refreshSettings();
    toast.success('Backend connection updated', nextValue ? `Using ${nextValue} for REST and WebSocket.` : 'Using relative URLs through the Vite dev proxy.');
  }

  return (
    <div className="max-w-2xl space-y-5">
      <p className="text-[13px] text-fg-2">
        By default the dashboard uses relative URLs (<span className="mono">/api</span>, <span className="mono">/ws</span>) that the Vite dev server proxies to{' '}
        <span className="mono">http://127.0.0.1:8000</span>. Set an absolute backend URL only if the backend runs elsewhere; it is stored in this browser only and is used for
        both REST and the WebSocket.
      </p>
      <Field label="Backend URL (optional)" error={error} help={current ? `Currently using ${current}` : 'Currently using the dev proxy (relative URLs).'}>
        {(p) => (
          <input
            {...p}
            className="input mono"
            placeholder="http://127.0.0.1:8000"
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              setError(null);
              setResult(null);
            }}
            spellCheck={false}
            autoComplete="off"
          />
        )}
      </Field>
      <div className="flex flex-wrap gap-2">
        <Button icon={Plug} onClick={test} loading={testing}>
          Test connection
        </Button>
        <Button
          variant="primary"
          icon={Save}
          onClick={() => {
            const parsed = validate();
            if (parsed.ok) apply(parsed.value);
          }}
          disabled={normalizeBackendUrl(value).ok && normalizeBackendUrl(value).value === current}
        >
          Save &amp; reconnect
        </Button>
        <Button variant="ghost" icon={RotateCcw} onClick={() => apply('')} disabled={!current}>
          Use dev proxy (clear)
        </Button>
      </div>
      {result && (
        <div
          role="status"
          className={`flex items-start gap-2.5 rounded-[var(--ns-radius-sm)] border p-3 text-[12px] ${result.ok ? 'border-ok/40 bg-ok/10' : 'border-crit/40 bg-crit/10'}`}
        >
          {result.ok ? <CheckCircle2 size={15} className="mt-0.5 text-ok" aria-hidden="true" /> : <XCircle size={15} className="mt-0.5 text-crit" aria-hidden="true" />}
          {result.ok ? (
            <div className="space-y-0.5 text-fg-2">
              <p className="font-semibold text-fg">Backend reachable · {result.ms} ms</p>
              <p className="mono">
                version {result.data?.version ?? '?'} · state {result.data?.state ?? '?'} · status {result.data?.status ?? '?'} · uptime {formatUptime(result.data?.uptime_seconds)}
              </p>
              <p className="mono">
                database {result.data?.database?.status ?? '?'} · capture {result.data?.capture?.available ? 'available' : 'unavailable'}
              </p>
            </div>
          ) : (
            <p className="text-fg-2">{result.message}</p>
          )}
        </div>
      )}
      <p className="flex items-start gap-2 text-[11px] text-fg-3">
        <Activity size={12} className="mt-0.5 flex-none" aria-hidden="true" />
        The WebSocket reconnects automatically with back-off (1 s → 15 s). For security the backend only accepts browser connections from localhost origins.
      </p>
    </div>
  );
}
