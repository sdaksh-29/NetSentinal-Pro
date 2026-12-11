import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertOctagon, FlaskConical, Play, Radar, RefreshCw, ShieldAlert, Square, TriangleAlert } from 'lucide-react';
import { api } from '../../lib/api';
import { DEFAULT_FILTER_PRESET, FILTER_PRESETS } from '../../lib/constants';
import { formatNumber, formatRelative } from '../../lib/format';
import { useApiQuery } from '../../hooks/useApiQuery';
import { useNow } from '../../hooks/useTime';
import { useHealth, refreshHealth } from '../../store/healthStore';
import { useSettingsData } from '../../store/settingsStore';
import { toast } from '../../store/toastStore';
import { useMonitoringStatus, useStats, wsManager } from '../../store/wsStore';
import { Card, CardHeader, Skeleton } from '../ui/Card';
import { Button } from '../ui/Button';
import { Field, Toggle } from '../ui/Form';

const HELP = {
  Windows: [
    'Install Npcap from npcap.com (tick “Install Npcap in WinPcap API-compatible Mode”).',
    'Close the backend, open a terminal with “Run as administrator”, and start the backend again.',
  ],
  Linux: [
    'Start the backend with root privileges (sudo), or',
    'grant raw-socket capability: sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f "$(which python3)")"',
  ],
  Darwin: ['Start the backend with sudo — BPF capture devices require root on macOS.'],
};

/** Honest explanation when passive capture is not possible on this machine. */
export function CaptureUnavailable({ capture, error }) {
  const navigate = useNavigate();
  const platform = (capture && capture.platform) || 'Windows';
  const steps = HELP[platform] || HELP.Windows;
  const detailsHelp = error && error.details && typeof error.details === 'object' && !Array.isArray(error.details) ? error.details.help : null;
  return (
    <div role="alert" className="space-y-3 rounded-[var(--ns-radius-sm)] border border-warn/40 bg-warn/10 p-3.5 text-[12px]">
      <div className="flex items-start gap-2.5">
        <TriangleAlert size={16} className="mt-0.5 flex-none text-warn" aria-hidden="true" />
        <div className="space-y-1">
          <p className="text-[13px] font-semibold text-fg">{error && error.code === 'PERMISSION_DENIED' ? 'Permission denied for packet capture' : 'Packet capture is not available'}</p>
          <p className="text-fg-2">{(error && error.message) || (capture && capture.reason) || 'This host cannot capture packets right now.'}</p>
        </div>
      </div>
      <div>
        <p className="section-label mb-1">How to enable it ({platform})</p>
        <ol className="list-decimal space-y-1 pl-5 text-fg-2">
          {steps.map((s) => (
            <li key={s} className={s.includes('setcap') ? 'mono text-[11px] break-all' : ''}>
              {s}
            </li>
          ))}
        </ol>
        {detailsHelp && <p className="mt-2 text-fg-2">{detailsHelp}</p>}
        {capture && (
          <p className="mono mt-2 text-[11px] text-fg-3">
            npcap: {capture.npcap_installed == null ? 'n/a' : capture.npcap_installed ? 'installed' : 'missing'} · privileged: {capture.privileged ? 'yes' : 'no'} · scapy:{' '}
            {capture.scapy_version || 'missing'}
          </p>
        )}
      </div>
      <Button variant="primary" icon={FlaskConical} onClick={() => navigate('/simulation')}>
        Use Simulation Lab instead
      </Button>
    </div>
  );
}

/**
 * Live capture controls: interface, filter preset, promiscuous mode, the
 * mandatory authorisation checkbox, start/stop and the capture-active indicator.
 */
export default function CaptureControl() {
  const navigate = useNavigate();
  const health = useHealth();
  const status = useMonitoringStatus();
  const liveStats = useStats('LIVE');
  const settings = useSettingsData();
  const now = useNow(1000);
  const ifaces = useApiQuery((signal) => api.interfaces({ signal }), []);

  const [ifaceSel, setIfaceSel] = useState(null);
  const [presetSel, setPresetSel] = useState(null);
  const [promiscSel, setPromiscSel] = useState(null);
  const [authorized, setAuthorized] = useState(false);
  const [errors, setErrors] = useState({});
  const [captureError, setCaptureError] = useState(null);
  const [busy, setBusy] = useState(false);

  const capDefaults = (settings && settings.settings && settings.settings.capture) || {};
  const list = (ifaces.data && ifaces.data.interfaces) || [];
  const defaultIface = capDefaults.interface && list.some((i) => i.name === capDefaults.interface) ? capDefaults.interface : (ifaces.data && ifaces.data.default_interface) || (list[0] && list[0].name) || '';
  const iface = ifaceSel ?? defaultIface;
  const preset = presetSel ?? capDefaults.filter_preset ?? DEFAULT_FILTER_PRESET;
  const promiscuous = promiscSel ?? Boolean(capDefaults.promiscuous);

  const capture = (ifaces.data && ifaces.data.capture) || (health.data && health.data.capture) || null;
  const live = status && status.live;
  const liveActive = Boolean(live && live.active);
  const simActive = Boolean(status && status.simulation && status.simulation.active);
  const unavailable = capture && capture.available === false;

  async function start(e) {
    e.preventDefault();
    const errs = {};
    if (!iface) errs.iface = 'Select the network interface to monitor.';
    if (!authorized) errs.authorized = 'Confirm that you are authorised to monitor this network before starting.';
    setErrors(errs);
    if (Object.keys(errs).length > 0) return;
    setBusy(true);
    setCaptureError(null);
    try {
      const { data } = await api.startMonitoring({ interface: iface, filter_preset: preset, promiscuous, authorized: true });
      wsManager.applyStatus(data);
      toast.success('Live monitoring started', `Passive capture on ${iface} (${preset} filter).`);
    } catch (err) {
      if (err.code === 'CAPTURE_UNAVAILABLE' || err.code === 'PERMISSION_DENIED') setCaptureError(err);
      else if (err.code === 'INTERFACE_NOT_FOUND') setErrors({ iface: err.message });
      else if (err.code === 'CONFIRMATION_REQUIRED') setErrors({ authorized: err.message });
      else toast.error('Could not start monitoring', err);
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    try {
      const { data } = await api.stopMonitoring();
      wsManager.applyStatus(data);
      toast.success('Live monitoring stopped', 'The capture session was closed and saved.');
      setAuthorized(false);
    } catch (err) {
      toast.error('Could not stop monitoring', err);
    } finally {
      setBusy(false);
    }
  }

  if (liveActive) {
    const packets = liveStats && liveStats.session_id === live.session_id ? liveStats.packets_total : live.packets_captured;
    return (
      <Card className="overflow-hidden border-crit/50">
        <div className="space-y-3 p-4" style={{ background: 'color-mix(in oklab, var(--ns-crit) 8%, transparent)' }}>
          <div className="flex items-center gap-3">
            <span className="live-dot" style={{ width: 12, height: 12 }} aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-[14px] font-bold tracking-wide text-crit" role="status">
                CAPTURE ACTIVE on <span className="mono">{live.interface}</span>
              </p>
              <p className="text-[12px] text-fg-2">
                Passive, metadata-only · filter <span className="mono">{live.filter_preset}</span> · promiscuous {live.promiscuous ? 'on' : 'off'}
              </p>
            </div>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[12px]">
            <dt className="text-fg-3">Session</dt>
            <dd className="mono text-right text-fg">#{live.session_id ?? '—'}</dd>
            <dt className="text-fg-3">Started</dt>
            <dd className="mono text-right text-fg">{formatRelative(live.started_at, now)}</dd>
            <dt className="text-fg-3">Packets captured</dt>
            <dd className="mono text-right text-fg">{formatNumber(packets)}</dd>
            <dt className="text-fg-3">Dropped</dt>
            <dd className="mono text-right text-fg">{formatNumber(live.packets_dropped)}</dd>
          </dl>
          {live.last_error && (
            <p className="flex items-start gap-2 rounded-md border border-crit/40 bg-crit/10 p-2 text-[12px] text-fg-2">
              <AlertOctagon size={14} className="mt-0.5 flex-none text-crit" aria-hidden="true" />
              {live.last_error}
            </p>
          )}
          <Button variant="danger" size="lg" icon={Square} className="w-full" loading={busy} onClick={stop}>
            Stop Monitoring
          </Button>
        </div>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader title="Live capture" subtitle="Passive, read-only packet capture" icon={Radar} />
      <form className="space-y-4 p-4" onSubmit={start} noValidate>
        {(unavailable || captureError) && <CaptureUnavailable capture={capture} error={captureError} />}

        {simActive && (
          <div className="flex items-start gap-2 rounded-[var(--ns-radius-sm)] border border-sim/40 bg-sim/10 p-3 text-[12px] text-fg-2" role="note">
            <FlaskConical size={14} className="mt-0.5 flex-none text-sim" aria-hidden="true" />
            <span>
              A simulation session is running. Live capture and simulation are mutually exclusive —{' '}
              <button type="button" className="font-medium text-accent hover:underline" onClick={() => navigate('/simulation')}>
                stop it in the Simulation Lab
              </button>{' '}
              first.
            </span>
          </div>
        )}

        <Field label="Network interface" required error={errors.iface} help={ifaces.error ? undefined : 'Only interfaces reported by the capture driver are listed.'}>
          {(p) =>
            ifaces.loading ? (
              <Skeleton className="h-8 w-full" />
            ) : ifaces.error ? (
              <div className="flex items-center gap-2 text-[12px] text-crit">
                Could not list interfaces: {ifaces.error.message}
                <button type="button" className="btn btn-ghost btn-sm" onClick={ifaces.refetch}>
                  <RefreshCw size={12} aria-hidden="true" /> Retry
                </button>
              </div>
            ) : (
              <select {...p} className="select" value={iface} onChange={(e) => setIfaceSel(e.target.value)} disabled={list.length === 0}>
                {list.length === 0 && <option value="">No interfaces found</option>}
                {list.map((i) => (
                  <option key={i.name} value={i.name}>
                    {i.name}
                    {i.description && i.description !== i.name ? ` — ${i.description}` : ''}
                    {i.ips && i.ips.length ? ` (${i.ips.join(', ')})` : ''}
                    {i.is_loopback ? ' [loopback]' : ''}
                    {i.is_default ? ' ★' : ''}
                  </option>
                ))}
              </select>
            )
          }
        </Field>

        <Field label="Capture filter" help={FILTER_PRESETS.find((f) => f.value === preset)?.description}>
          {(p) => (
            <select {...p} className="select" value={preset} onChange={(e) => setPresetSel(e.target.value)}>
              {FILTER_PRESETS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          )}
        </Field>

        <div className="space-y-2">
          <Toggle checked={promiscuous} onChange={(v) => setPromiscSel(v)} label="Promiscuous mode" description="Off by default. Captures frames addressed to other hosts." />
          {promiscuous && (
            <p className="flex items-start gap-2 rounded-md border border-warn/40 bg-warn/10 p-2 text-[12px] text-fg-2" role="note">
              <ShieldAlert size={13} className="mt-0.5 flex-none text-warn" aria-hidden="true" />
              Enable promiscuous mode only on networks you administer. Many Wi-Fi adapters ignore it; switched networks only deliver your own traffic plus broadcasts.
            </p>
          )}
        </div>

        <div>
          <label className="flex cursor-pointer items-start gap-2.5 text-[13px] text-fg">
            <input
              type="checkbox"
              className="checkbox mt-0.5"
              checked={authorized}
              onChange={(e) => {
                setAuthorized(e.target.checked);
                if (e.target.checked) setErrors((x) => ({ ...x, authorized: undefined }));
              }}
              aria-invalid={errors.authorized ? 'true' : undefined}
              aria-describedby="auth-help"
            />
            <span>
              I am authorised to monitor this network <span className="text-crit">*</span>
              <span id="auth-help" className="block text-[12px] text-fg-3">
                Monitoring networks without permission may be illegal. Only metadata (addresses, ports, sizes, flags, DNS names) is processed.
              </span>
            </span>
          </label>
          {errors.authorized && (
            <p className="field-error" role="alert">
              {errors.authorized}
            </p>
          )}
        </div>

        <Button type="submit" variant="primary" size="lg" icon={Play} className="w-full" loading={busy} disabled={simActive || unavailable || list.length === 0}>
          Start Monitoring
        </Button>
        {unavailable && (
          <button type="button" className="btn btn-ghost btn-sm w-full" onClick={() => Promise.all([refreshHealth(), ifaces.refetch()])}>
            <RefreshCw size={12} aria-hidden="true" /> Re-check capture capability
          </button>
        )}
      </form>
    </Card>
  );
}
