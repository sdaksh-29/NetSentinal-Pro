import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bell, Database, FlaskConical, HardDrive, Palette, Plug, Radar, RefreshCw, RotateCcw, Save, ShieldCheck, Trash2, Volume2 } from 'lucide-react';
import { api, fieldErrorsFrom } from '../lib/api';
import { FILTER_PRESETS, SEVERITIES } from '../lib/constants';
import { formatBytes, formatNumber, humanizeEnum } from '../lib/format';
import {
  draftToSection,
  ruleDraftChanged,
  ruleDraftToPayload,
  rulesToDrafts,
  sectionDirty,
  settingsToDrafts,
  validateRuleDraft,
  validateSectionDraft,
} from '../lib/settingsForm';
import { useApiQuery } from '../hooks/useApiQuery';
import { playAlertSound } from '../store/bootstrap';
import { applySettingsPayload, refreshSettings, useSettingsState } from '../store/settingsStore';
import { toast } from '../store/toastStore';
import { useMonitoringStatus } from '../store/wsStore';
import BackendConnection from '../components/settings/BackendConnection';
import DetectionRulesEditor from '../components/settings/DetectionRulesEditor';
import { Button } from '../components/ui/Button';
import { Card, SkeletonRows } from '../components/ui/Card';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { ErrorState } from '../components/ui/EmptyState';
import { Field, Toggle } from '../components/ui/Form';
import { Tabs } from '../components/ui/Tabs';

const TABS = [
  { id: 'monitoring', label: 'Monitoring', icon: Radar, section: 'capture' },
  { id: 'detection', label: 'Detection', icon: ShieldCheck, section: 'rules' },
  { id: 'alerts', label: 'Alerts', icon: Bell, section: 'alerts' },
  { id: 'retention', label: 'Data retention', icon: HardDrive, section: 'retention' },
  { id: 'simulation', label: 'Simulation', icon: FlaskConical, section: 'simulation' },
  { id: 'connection', label: 'Backend connection', icon: Plug, section: null },
  { id: 'appearance', label: 'Appearance', icon: Palette, section: 'ui' },
  { id: 'database', label: 'Database', icon: Database, section: null },
];

const SECTION_LABELS = { capture: 'Monitoring', alerts: 'Alert', retention: 'Retention', simulation: 'Simulation', ui: 'Appearance', rules: 'Detection rule' };

function NumberField({ label, value, onChange, error, help, min, max, step = 1, unit }) {
  return (
    <Field label={label} error={error} help={help}>
      {(p) => (
        <div className="flex items-center gap-2">
          <input {...p} type="number" className="input mono w-[160px]" value={value} min={min} max={max} step={step} onChange={(e) => onChange(e.target.value)} />
          {unit && <span className="text-[12px] text-fg-3">{unit}</span>}
        </div>
      )}
    </Field>
  );
}

function ThemeCard({ value, current, onSelect, title, description, swatches }) {
  const active = value === current;
  return (
    <button
      type="button"
      role="radio"
      aria-checked={active}
      onClick={() => onSelect(value)}
      className={`flex-1 rounded-[var(--ns-radius-sm)] border p-3 text-left transition-colors ${active ? 'border-accent bg-accent/10' : 'border-line-strong bg-panel hover:bg-hover'}`}
    >
      <div className="mb-2 flex gap-1.5" aria-hidden="true">
        {swatches.map((c) => (
          <span key={c} className="h-6 w-6 rounded-md border border-white/10" style={{ background: c }} />
        ))}
      </div>
      <p className="text-[13px] font-semibold text-fg">{title}</p>
      <p className="text-[12px] text-fg-3">{description}</p>
    </button>
  );
}

/** Settings: monitoring, detection rules, alerts, retention, simulation, backend connection, appearance, database. */
export default function SettingsPage() {
  const [params, setParams] = useSearchParams();
  const tab = TABS.some((t) => t.id === params.get('tab')) ? params.get('tab') : 'monitoring';
  const state = useSettingsState();
  const status = useMonitoringStatus();
  const data = state.data;

  const [drafts, setDrafts] = useState(null);
  const [ruleDrafts, setRuleDrafts] = useState(null);
  const [syncedAt, setSyncedAt] = useState(null);
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(null);
  const [confirm, setConfirm] = useState(null); // 'rules' | 'database'
  const [busyConfirm, setBusyConfirm] = useState(false);

  // (Re)initialise drafts whenever fresh settings arrive, keeping unsaved edits of other sections.
  if (data && syncedAt !== state.loadedAt) {
    const fresh = settingsToDrafts(data.settings);
    const freshRules = rulesToDrafts(data.rules);
    setSyncedAt(state.loadedAt);
    setDrafts((prev) => {
      if (!prev) return { ...fresh, __base: fresh };
      const next = { ...fresh };
      for (const key of Object.keys(fresh)) {
        if (prev[key] && prev.__base && JSON.stringify(prev[key]) !== JSON.stringify(prev.__base[key])) next[key] = prev[key];
      }
      next.__base = fresh;
      return next;
    });
    setRuleDrafts((prev) => {
      if (!prev) return { ...freshRules, __base: freshRules };
      const next = { ...freshRules };
      for (const r of data.rules) {
        const old = prev[r.rule_id];
        const oldBase = prev.__base && prev.__base[r.rule_id];
        if (old && oldBase && JSON.stringify(old) !== JSON.stringify(oldBase)) next[r.rule_id] = old;
      }
      next.__base = freshRules;
      return next;
    });
  }

  const ifaces = useApiQuery((signal) => api.interfaces({ signal }), [], { enabled: tab === 'monitoring' });

  const setField = (section, key, value) => {
    setDrafts((d) => ({ ...d, [section]: { ...d[section], [key]: value } }));
    setErrors((e) => {
      const k = `${section}.${key}`;
      if (!e[k]) return e;
      const next = { ...e };
      delete next[k];
      return next;
    });
  };

  const dirtyRules = useMemo(() => (data && ruleDrafts ? data.rules.filter((r) => ruleDrafts[r.rule_id] && ruleDraftChanged(r, ruleDrafts[r.rule_id])) : []), [data, ruleDrafts]);
  const isDirty = (section) => {
    if (!data || !drafts) return false;
    if (section === 'rules') return dirtyRules.length > 0;
    return sectionDirty(section, drafts[section], data.settings);
  };

  async function saveSection(section) {
    let body;
    let clientErrors = {};
    if (section === 'rules') {
      for (const r of dirtyRules) clientErrors = { ...clientErrors, ...validateRuleDraft(r, ruleDrafts[r.rule_id]) };
      body = { rules: dirtyRules.map((r) => ruleDraftToPayload(r, ruleDrafts[r.rule_id])) };
    } else {
      clientErrors = validateSectionDraft(section, drafts[section]);
      body = { [section]: draftToSection(section, drafts[section]) };
    }
    setErrors(clientErrors);
    if (Object.keys(clientErrors).length) {
      toast.error('Some values are invalid', 'Fix the highlighted fields and save again.');
      return;
    }
    setSaving(section);
    try {
      const { data: payload } = await api.updateSettings(body);
      // Saved section adopts the server's normalised values.
      if (section === 'rules') setRuleDrafts((prev) => ({ ...prev, ...rulesToDrafts(payload.rules), __base: rulesToDrafts(payload.rules) }));
      else setDrafts((prev) => ({ ...prev, [section]: settingsToDrafts(payload.settings)[section], __base: settingsToDrafts(payload.settings) }));
      applySettingsPayload(payload);
      toast.success('Settings saved', `${SECTION_LABELS[section]} settings were updated${section === 'rules' ? ' and apply to the running detectors immediately' : ''}.`);
    } catch (err) {
      const fe = fieldErrorsFrom(err);
      setErrors(fe);
      toast.error(err.code === 'VALIDATION_ERROR' ? 'The backend rejected some values' : 'Could not save settings', Object.keys(fe).length ? Object.values(fe)[0] : err);
    } finally {
      setSaving(null);
    }
  }

  function discard(section) {
    if (!data) return;
    if (section === 'rules') setRuleDrafts({ ...rulesToDrafts(data.rules), __base: rulesToDrafts(data.rules) });
    else setDrafts((d) => ({ ...d, [section]: settingsToDrafts(data.settings)[section] }));
    setErrors({});
  }

  async function runConfirm() {
    setBusyConfirm(true);
    try {
      if (confirm === 'rules') {
        const { data: payload } = await api.resetRules();
        setRuleDrafts({ ...rulesToDrafts(payload.rules), __base: rulesToDrafts(payload.rules) });
        applySettingsPayload(payload);
        toast.success('Detection rules reset', 'All thresholds and base scores were restored to their defaults.');
      } else if (confirm === 'database') {
        await api.resetDatabase();
        toast.success('Database reset', 'Events, alerts, notes, devices, sessions, snapshots and reports were deleted. Settings were kept.');
        refreshSettings();
      }
      setConfirm(null);
      return true;
    } catch (err) {
      toast.error(confirm === 'database' ? 'Database reset failed' : 'Rule reset failed', err);
      return false;
    } finally {
      setBusyConfirm(false);
    }
  }

  const current = TABS.find((t) => t.id === tab);
  const section = current.section;
  const running = Boolean(status && ((status.live && status.live.active) || (status.simulation && status.simulation.active)));

  let body;
  if (tab === 'connection') {
    // Always available — even when the backend is unreachable (that is when it is needed most).
    body = <BackendConnection />;
  } else if (!data || !drafts || !ruleDrafts) {
    body =
      state.status === 'error' ? (
        <div>
          <ErrorState error={state.error} onRetry={refreshSettings} title="Could not load settings" />
          <div className="text-center">
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setParams({ tab: 'connection' }, { replace: true })}>
              <Plug size={13} aria-hidden="true" /> Check the backend connection
            </button>
          </div>
        </div>
      ) : (
        <SkeletonRows rows={6} />
      );
  } else if (tab === 'monitoring') {
    const d = drafts.capture;
    const list = (ifaces.data && ifaces.data.interfaces) || [];
    body = (
      <div className="grid max-w-3xl grid-cols-1 gap-5 md:grid-cols-2">
        <Field label="Default interface" help="Pre-selected on the Live Network page." error={errors['capture.interface']}>
          {(p) => (
            <select {...p} className="select" value={d.interface} onChange={(e) => setField('capture', 'interface', e.target.value)}>
              <option value="">Auto (system default{ifaces.data && ifaces.data.default_interface ? `: ${ifaces.data.default_interface}` : ''})</option>
              {d.interface && !list.some((i) => i.name === d.interface) && <option value={d.interface}>{d.interface} (not currently present)</option>}
              {list.map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name}
                  {i.ips && i.ips.length ? ` (${i.ips.join(', ')})` : ''}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Default capture filter" help={FILTER_PRESETS.find((f) => f.value === d.filter_preset)?.description} error={errors['capture.filter_preset']}>
          {(p) => (
            <select {...p} className="select" value={d.filter_preset} onChange={(e) => setField('capture', 'filter_preset', e.target.value)}>
              {FILTER_PRESETS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <div className="md:col-span-2">
          <Toggle checked={d.promiscuous} onChange={(v) => setField('capture', 'promiscuous', v)} label="Promiscuous mode by default" description="Off is recommended. Only enable on networks you administer." />
        </div>
        <Field
          className="md:col-span-2"
          label="Internal networks (CIDR, one per line)"
          error={errors['capture.internal_networks']}
          help="Addresses inside these networks are 'internal'; everything else is 'external' (affects risk scoring and the topology rings). Max 32."
        >
          {(p) => <textarea {...p} className="textarea mono" rows={6} value={d.internal_networks} onChange={(e) => setField('capture', 'internal_networks', e.target.value)} spellCheck={false} />}
        </Field>
        <NumberField
          label="Max stored events per second"
          value={d.max_events_per_second}
          onChange={(v) => setField('capture', 'max_events_per_second', v)}
          error={errors['capture.max_events_per_second']}
          help="10–5000. Statistics still count every packet; this caps database writes."
          min={10}
          max={5000}
        />
      </div>
    );
  } else if (tab === 'detection') {
    body = (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="max-w-3xl text-[13px] text-fg-2">
            Thresholds apply immediately to the running detectors after saving. Risk score = base score + intensity (+10 per doubling of the threshold, max +30) + 10 external source + 5 critical
            target + 5 repeated.
          </p>
          <Button variant="danger-outline" icon={RotateCcw} onClick={() => setConfirm('rules')}>
            Reset to defaults
          </Button>
        </div>
        <DetectionRulesEditor
          rules={data.rules}
          drafts={ruleDrafts}
          errors={errors}
          onChange={(id, draft) => {
            setRuleDrafts((prev) => ({ ...prev, [id]: draft }));
          }}
        />
      </div>
    );
  } else if (tab === 'alerts') {
    const d = drafts.alerts;
    body = (
      <div className="grid max-w-3xl grid-cols-1 gap-5 md:grid-cols-2">
        <NumberField
          label="Alert cooldown"
          unit="seconds"
          value={d.cooldown_seconds}
          onChange={(v) => setField('alerts', 'cooldown_seconds', v)}
          error={errors['alerts.cooldown_seconds']}
          help="5–3600. A repeating pattern updates one alert instead of creating new ones."
          min={5}
          max={3600}
        />
        <NumberField
          label="Device status window"
          unit="minutes"
          value={d.status_window_minutes}
          onChange={(v) => setField('alerts', 'status_window_minutes', v)}
          error={errors['alerts.status_window_minutes']}
          help="1–1440. How long an alert keeps a device coloured as suspicious/high/critical."
          min={1}
          max={1440}
        />
        <Field label="Toast notifications from" help="New alerts at or above this severity pop up as toasts." error={errors['alerts.toast_min_severity']}>
          {(p) => (
            <select {...p} className="select" value={d.toast_min_severity} onChange={(e) => setField('alerts', 'toast_min_severity', e.target.value)}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}
        </Field>
        <div className="space-y-2">
          <Toggle checked={d.sound} onChange={(v) => setField('alerts', 'sound', v)} label="Sound for toast alerts" description="Short tone for alerts that produce a toast." />
          <Button size="sm" icon={Volume2} onClick={() => playAlertSound('HIGH')}>
            Test sound
          </Button>
        </div>
      </div>
    );
  } else if (tab === 'retention') {
    const d = drafts.retention;
    body = (
      <div className="grid max-w-3xl grid-cols-1 gap-5 md:grid-cols-3">
        <NumberField
          label="Keep events for"
          unit="days"
          value={d.event_retention_days}
          onChange={(v) => setField('retention', 'event_retention_days', v)}
          error={errors['retention.event_retention_days']}
          help="1–365"
          min={1}
          max={365}
        />
        <NumberField
          label="Maximum stored events"
          value={d.max_events}
          onChange={(v) => setField('retention', 'max_events', v)}
          error={errors['retention.max_events']}
          help="1 000 – 5 000 000 (oldest removed first)"
          min={1000}
          max={5000000}
          step={1000}
        />
        <NumberField
          label="Keep alerts for"
          unit="days"
          value={d.alert_retention_days}
          onChange={(v) => setField('retention', 'alert_retention_days', v)}
          error={errors['retention.alert_retention_days']}
          help="1–3650"
          min={1}
          max={3650}
        />
      </div>
    );
  } else if (tab === 'simulation') {
    const d = drafts.simulation;
    body = (
      <div className="grid max-w-3xl grid-cols-1 gap-5 md:grid-cols-2">
        <NumberField label="Default speed" unit="×" value={d.speed} onChange={(v) => setField('simulation', 'speed', v)} error={errors['simulation.speed']} help="0.25–5" min={0.25} max={5} step={0.25} />
        <NumberField
          label="Default seed"
          value={d.seed}
          onChange={(v) => setField('simulation', 'seed', v)}
          error={errors['simulation.seed']}
          help="0–2147483647. Same seed → same event sequence."
          min={0}
          max={2147483647}
        />
        <Toggle checked={d.background_traffic} onChange={(v) => setField('simulation', 'background_traffic', v)} label="Background traffic" description="Normal LAN chatter during attack scenarios." />
        <Toggle checked={d.autostart_normal} onChange={(v) => setField('simulation', 'autostart_normal', v)} label="Autostart normal traffic" description="Start the 'normal network activity' simulation when the backend boots." />
      </div>
    );
  } else if (tab === 'appearance') {
    const d = drafts.ui;
    body = (
      <div className="max-w-3xl space-y-5">
        <div>
          <span className="label">Theme</span>
          <div role="radiogroup" aria-label="Theme" className="flex flex-wrap gap-3">
            <ThemeCard value="navy" current={d.theme} onSelect={(v) => setField('ui', 'theme', v)} title="Navy (default)" description="Dark navy security console" swatches={['#070B14', '#0F1729', '#3B82F6', '#22D3EE']} />
            <ThemeCard value="classic" current={d.theme} onSelect={(v) => setField('ui', 'theme', v)} title="Classic" description="Original NetSentinel terminal green with scanlines" swatches={['#0A0E0F', '#12171A', '#39FF88', '#FF3B30']} />
          </div>
        </div>
        <Field label="Operator name" error={errors['ui.operator_name']} help="Shown in the top bar and recorded as the author of investigation notes (1–40 characters).">
          {(p) => <input {...p} className="input max-w-sm" value={d.operator_name} maxLength={40} onChange={(e) => setField('ui', 'operator_name', e.target.value)} />}
        </Field>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <Toggle checked={d.reduced_motion} onChange={(v) => setField('ui', 'reduced_motion', v)} label="Reduced motion" description="Disables animations, pulses and particles." />
          <Toggle checked={d.show_all_labels} onChange={(v) => setField('ui', 'show_all_labels', v)} label="Show all 3D labels" description="Default shows key nodes only." />
          <Toggle checked={d.auto_rotate} onChange={(v) => setField('ui', 'auto_rotate', v)} label="Auto-rotate 3D view" description="Slow camera orbit by default." />
        </div>
      </div>
    );
  } else if (tab === 'database') {
    const db = data.database || {};
    body = (
      <div className="max-w-3xl space-y-5">
        <dl className="grid grid-cols-[160px_1fr] gap-x-4 gap-y-2 text-[13px]">
          <dt className="text-fg-3">File</dt>
          <dd className="mono break-all text-fg">{db.path || '—'}</dd>
          <dt className="text-fg-3">Engine</dt>
          <dd className="text-fg">{db.engine || 'SQLite'}</dd>
          <dt className="text-fg-3">Size</dt>
          <dd className="mono text-fg">{formatBytes(db.size_bytes)}</dd>
          <dt className="text-fg-3">Schema version</dt>
          <dd className="mono text-fg">{db.schema_version ?? '—'}</dd>
        </dl>
        <div>
          <div className="mb-2 flex items-center justify-between">
            <p className="section-label">Row counts</p>
            <Button size="sm" icon={RefreshCw} onClick={refreshSettings}>
              Refresh
            </Button>
          </div>
          <table className="table table-compact max-w-md">
            <tbody>
              {Object.entries(db.counts || {}).map(([k, v]) => (
                <tr key={k}>
                  <td className="text-fg-2">{humanizeEnum(k)}</td>
                  <td className="mono text-right text-fg">{formatNumber(v)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="rounded-[var(--ns-radius-sm)] border border-crit/40 bg-crit/5 p-4">
          <p className="text-[13px] font-semibold text-fg">Reset database</p>
          <p className="mt-1 text-[12px] text-fg-2">Deletes all events, alerts, notes, devices, sessions, traffic snapshots and reports (LIVE and SIMULATION). Settings and detection rules are kept.</p>
          <Button className="mt-3" variant="danger" icon={Trash2} onClick={() => setConfirm('database')} disabled={running}>
            Reset database…
          </Button>
          {running && <p className="mt-2 text-[11px] text-fg-3">Stop live monitoring and any simulation before resetting the database.</p>}
        </div>
      </div>
    );
  }

  const showSave = section && data && drafts && ruleDrafts;
  const dirty = showSave && isDirty(section);

  return (
    <div className="mx-auto max-w-[1400px] space-y-4 p-5">
      <Card>
        <Tabs
          className="px-3"
          tabs={TABS.map((t) => ({ id: t.id, label: t.label, icon: t.icon, badge: t.section && isDirty(t.section) ? '•' : undefined }))}
          value={tab}
          onChange={(id) => {
            setErrors({});
            setParams(id === 'monitoring' ? {} : { tab: id }, { replace: true });
          }}
        />
        <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="p-5">
          {body}
        </div>
        {showSave && (
          <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-3">
            {dirty && <span className="mr-auto text-[12px] text-warn">Unsaved changes</span>}
            <Button variant="ghost" onClick={() => discard(section)} disabled={!dirty || saving === section}>
              Discard
            </Button>
            <Button variant="primary" icon={Save} onClick={() => saveSection(section)} loading={saving === section} disabled={!dirty}>
              Save {current.label.toLowerCase()}
            </Button>
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={confirm === 'rules'}
        onClose={() => setConfirm(null)}
        onConfirm={runConfirm}
        loading={busyConfirm}
        title="Reset detection rules?"
        confirmLabel="Reset rules"
        message="All rule thresholds, base scores and enabled flags return to their defaults. This applies immediately to the running detectors."
      />
      <ConfirmDialog
        open={confirm === 'database'}
        onClose={() => setConfirm(null)}
        onConfirm={runConfirm}
        loading={busyConfirm}
        title="Reset the database?"
        confirmLabel="Delete all data"
        confirmText="RESET"
        message="This permanently deletes every stored event, alert, investigation note, device, session, traffic snapshot and report. Settings and detection rules are kept. This cannot be undone."
      />
    </div>
  );
}
