import { useState } from 'react';
import { CheckCircle2, Circle, CircleDashed, Clock, FlaskConical, Gauge, Hash, Play, Radar, RotateCcw, Square, Trash2, Zap } from 'lucide-react';
import { api } from '../lib/api';
import { THREAT_TYPE_LABELS } from '../lib/constants';
import { formatDuration, formatNumber, formatRate, formatRelative, toMillis } from '../lib/format';
import { validateNumber } from '../lib/validation';
import { useApiQuery } from '../hooks/useApiQuery';
import { useModeAlerts } from '../hooks/useModes';
import { useNow } from '../hooks/useTime';
import { useSettingsData } from '../store/settingsStore';
import { toast } from '../store/toastStore';
import { useMonitoringStatus, useStats, useTopology, wsManager } from '../store/wsStore';
import ThreatFeed from '../components/ThreatFeed';
import TopologyView from '../components/topology/TopologyView';
import { SimulationBanner } from '../components/SimulationBanner';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, SkeletonRows } from '../components/ui/Card';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { Field, Toggle } from '../components/ui/Form';

const SEED_MAX = 2147483647;

function DetectionChecklist({ expected = [], detected = [] }) {
  if (!expected.length) return <p className="text-[12px] text-fg-3">This scenario is not expected to trigger detections (baseline traffic).</p>;
  return (
    <ul className="space-y-1.5">
      {expected.map((t) => {
        const ok = detected.includes(t);
        return (
          <li key={t} className="flex items-center gap-2 text-[12px]">
            {ok ? <CheckCircle2 size={14} className="text-ok" aria-label="detected" /> : <CircleDashed size={14} className="text-fg-3" aria-label="not detected yet" />}
            <span className={ok ? 'text-fg' : 'text-fg-2'}>{THREAT_TYPE_LABELS[t] || t}</span>
            <span className={`ml-auto text-[11px] ${ok ? 'text-ok' : 'text-fg-3'}`}>{ok ? 'Detected' : 'Pending'}</span>
          </li>
        );
      })}
      {detected
        .filter((t) => !expected.includes(t))
        .map((t) => (
          <li key={`extra-${t}`} className="flex items-center gap-2 text-[12px]">
            <Circle size={14} className="text-warn" aria-hidden="true" />
            <span className="text-fg-2">{THREAT_TYPE_LABELS[t] || t}</span>
            <span className="ml-auto text-[11px] text-warn">Also detected</span>
          </li>
        ))}
    </ul>
  );
}

/** Simulation Lab: run reproducible synthetic scenarios through the real detection engine. */
export default function SimulationPage() {
  const status = useMonitoringStatus();
  const settings = useSettingsData();
  const stats = useStats('SIMULATION');
  const topology = useTopology('SIMULATION');
  const alerts = useModeAlerts('SIMULATION');
  const now = useNow(1000);
  const scenarios = useApiQuery((signal) => api.scenarios({ signal }), []);

  const simDefaults = (settings && settings.settings && settings.settings.simulation) || {};
  const [speedInput, setSpeedInput] = useState(null);
  const [seedInput, setSeedInput] = useState(null);
  const [bgInput, setBgInput] = useState(null);
  const speed = speedInput ?? String(simDefaults.speed ?? 1);
  const seed = seedInput ?? (simDefaults.seed != null ? String(simDefaults.seed) : '42');
  const background = bgInput ?? (simDefaults.background_traffic ?? true);

  const [busy, setBusy] = useState(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);

  const sim = (status && status.simulation) || {};
  const liveActive = Boolean(status && status.live && status.live.active);
  const simActive = Boolean(sim.active);
  const scenarioRunning = Boolean(sim.scenario_running ?? (simActive && sim.scenario && sim.scenario !== 'normal' && (sim.progress ?? 0) < 1));
  const speedError = validateNumber(speed, { min: 0.25, max: 5, label: 'Speed' });
  const seedError = seed === '' ? null : validateNumber(seed, { min: 0, max: SEED_MAX, integer: true, label: 'Seed' });
  const formInvalid = Boolean(speedError || seedError);

  const runBlockReason = liveActive
    ? 'Live capture is running. Stop it on the Live Network page first — live and simulated traffic are never mixed.'
    : scenarioRunning
      ? 'An attack scenario is still in progress. Wait for it to finish or stop the simulation.'
      : null;

  async function run(scenarioId) {
    if (formInvalid) {
      toast.error('Check the simulation options', speedError || seedError);
      return;
    }
    setBusy(scenarioId);
    try {
      const body = { scenario: scenarioId, speed: Number(speed), background_traffic: Boolean(background) };
      if (seed !== '') body.seed = Number(seed);
      const { data } = await api.startSimulation(body);
      wsManager.applyStatus(data);
      const name = (Array.isArray(scenarios.data) ? scenarios.data.find((s) => s.id === scenarioId)?.name : null) || scenarioId;
      toast.success('Scenario started', `${name} — synthetic events are flowing through the detection engine.`);
    } catch (err) {
      toast.error(err.code === 'CONFLICT' ? 'Cannot start scenario' : 'Could not start simulation', err);
    } finally {
      setBusy(null);
    }
  }

  async function stop() {
    setBusy('stop');
    try {
      const { data } = await api.stopSimulation();
      wsManager.applyStatus(data);
      toast.success('Simulation stopped', 'The simulation session was ended and saved.');
    } catch (err) {
      toast.error('Could not stop simulation', err);
    } finally {
      setBusy(null);
    }
  }

  async function reset() {
    setResetting(true);
    try {
      await api.resetSimulation();
      toast.success('Simulation data reset', 'All SIMULATION events, alerts, devices, sessions and snapshots were deleted.');
      setResetOpen(false);
      return true;
    } catch (err) {
      toast.error('Reset failed', err);
      return false;
    } finally {
      setResetting(false);
    }
  }

  const list = Array.isArray(scenarios.data) ? scenarios.data : [];
  const progress = Math.max(0, Math.min(1, Number(sim.progress) || 0));
  const elapsed = sim.started_at ? (now - toMillis(sim.started_at)) / 1000 : null;
  const lastResult = sim.last_result;

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <SimulationBanner>
        <span className="text-fg-3">
          Scenarios generate synthetic packets that run through the same detection engine as live capture. Everything they produce is stored and labelled SIMULATION.
        </span>
      </SimulationBanner>

      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" size="lg" icon={Zap} onClick={() => run('mixed')} loading={busy === 'mixed'} disabled={Boolean(runBlockReason) || formInvalid}>
          RUN DEMO SCENARIO
        </Button>
        <Button variant="danger" size="lg" icon={Square} onClick={stop} loading={busy === 'stop'} disabled={!simActive}>
          STOP SIMULATION
        </Button>
        {runBlockReason && <p className="text-[12px] text-warn">{runBlockReason}</p>}
        {!runBlockReason && !simActive && <p className="text-[12px] text-fg-3">The demo runs a guided mix of every attack pattern (port scan, brute force, exfiltration, SYN flood, DNS & ICMP anomalies).</p>}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          <Card>
            <CardHeader title="Live progress" subtitle={simActive ? `Session #${sim.session_id ?? '—'}` : 'No simulation running'} icon={Gauge} />
            <div className="space-y-4 p-4">
              {simActive ? (
                <>
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[14px] font-semibold text-fg">{sim.scenario_name || sim.scenario || 'Background traffic only'}</p>
                      <Badge cssVar={scenarioRunning ? '--ns-sim' : '--ns-ok'} dot={scenarioRunning}>
                        {scenarioRunning ? 'RUNNING' : 'IDLE SESSION'}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-[12px] text-fg-3">Phase: {sim.phase || '—'}</p>
                  </div>
                  <div>
                    <div className="mb-1 flex justify-between text-[11px] text-fg-3">
                      <span>Progress</span>
                      <span className="mono text-fg-2">{Math.round(progress * 100)}%</span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-elevated" role="progressbar" aria-valuenow={Math.round(progress * 100)} aria-valuemin={0} aria-valuemax={100} aria-label="Scenario progress">
                      <div className="h-full rounded-full transition-[width] duration-500" style={{ width: `${progress * 100}%`, background: 'var(--ns-sim)' }} />
                    </div>
                  </div>
                  <dl className="grid grid-cols-2 gap-2 text-[12px]">
                    {[
                      ['Events generated', formatNumber(sim.events_generated)],
                      ['Alerts triggered', formatNumber(sim.alerts_triggered)],
                      ['Packets / s', formatRate(stats ? stats.packets_per_second : null)],
                      ['Elapsed', elapsed != null ? formatDuration(elapsed) : '—'],
                    ].map(([k, v]) => (
                      <div key={k} className="rounded-lg border border-line bg-panel px-3 py-2">
                        <dt className="text-[11px] text-fg-3">{k}</dt>
                        <dd className="mono text-[15px] font-semibold text-fg">{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <p className="mono text-[11px] text-fg-3">
                    background traffic {sim.background_traffic ? 'on' : 'off'}
                    {sim.speed != null ? ` · speed ${sim.speed}×` : ''}
                    {sim.seed != null ? ` · seed ${sim.seed}` : ''}
                  </p>
                  <div>
                    <p className="section-label mb-2">Expected vs detected</p>
                    <DetectionChecklist expected={sim.expected_detections || []} detected={sim.detected || []} />
                  </div>
                </>
              ) : (
                <EmptyState
                  compact
                  icon={FlaskConical}
                  title="No simulation running"
                  message={lastResult ? null : 'Press RUN DEMO SCENARIO or pick a scenario below.'}
                  showSourceActions={false}
                />
              )}
              {lastResult && !scenarioRunning && (
                <div className="rounded-lg border border-line bg-panel p-3 text-[12px]">
                  <p className="section-label mb-1.5">Last scenario result</p>
                  <p className="text-fg">
                    {lastResult.name || lastResult.scenario}{' '}
                    <span className={lastResult.outcome === 'success' || lastResult.outcome === 'PASSED' ? 'text-ok' : 'text-fg-3'}>({lastResult.outcome || 'finished'})</span>
                  </p>
                  <p className="mono mt-0.5 text-[11px] text-fg-3">
                    {formatNumber(lastResult.events_generated)} events · {formatNumber(lastResult.alerts_triggered)} alerts · {formatRelative(lastResult.finished_at, now)}
                  </p>
                  <div className="mt-2">
                    <DetectionChecklist expected={lastResult.expected || []} detected={lastResult.detected || []} />
                  </div>
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Options" subtitle="Applied to the next scenario you start" icon={Hash} />
            <div className="space-y-4 p-4">
              <Field label="Speed (0.25× – 5×)" error={speedError} help="Higher speeds compress the scenario timeline.">
                {(p) => (
                  <div className="flex items-center gap-3">
                    <input
                      type="range"
                      min="0.25"
                      max="5"
                      step="0.25"
                      value={Number.isFinite(Number(speed)) ? Math.min(5, Math.max(0.25, Number(speed))) : 1}
                      onChange={(e) => setSpeedInput(e.target.value)}
                      className="flex-1 accent-[var(--ns-accent)]"
                      aria-label="Speed slider"
                    />
                    <input {...p} type="number" min="0.25" max="5" step="0.25" className="input mono w-[84px]" value={speed} onChange={(e) => setSpeedInput(e.target.value)} />
                  </div>
                )}
              </Field>
              <Field label="Seed" error={seedError} help="Same seed + scenario → identical event sequence (reproducible demo). Leave empty for a random run.">
                {(p) => <input {...p} type="number" min="0" max={SEED_MAX} step="1" className="input mono" value={seed} onChange={(e) => setSeedInput(e.target.value)} />}
              </Field>
              <Toggle checked={Boolean(background)} onChange={(v) => setBgInput(v)} label="Background traffic" description="Normal LAN chatter around the attack (session keeps running until you stop it)." />
            </div>
          </Card>

          <Card>
            <CardHeader title="Simulation data" icon={Trash2} />
            <div className="space-y-2 p-4 text-[12px] text-fg-2">
              <p>Delete every SIMULATION-mode event, alert, device, session and snapshot. Live data is not touched.</p>
              <Button variant="danger-outline" icon={RotateCcw} onClick={() => setResetOpen(true)} disabled={simActive}>
                Reset simulation data
              </Button>
              {simActive && <p className="text-[11px] text-fg-3">Stop the running simulation before resetting.</p>}
            </div>
          </Card>
        </div>

        <div className="space-y-4 xl:col-span-8">
          <Card className="overflow-hidden">
            <CardHeader title="Simulated network" subtitle="Live 3D topology of the synthetic LAN" icon={Radar} actions={<Badge cssVar="--ns-sim">SIMULATION</Badge>} />
            <div className="h-[400px] p-2">
              <TopologyView topology={topology} mode="SIMULATION" compact emptyActions={false} emptyMessage="Press RUN DEMO SCENARIO (or run any scenario) to populate the simulated network." />
            </div>
          </Card>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card className="flex flex-col">
              <CardHeader title="Simulation alerts" subtitle="Detections from synthetic traffic, newest first" icon={Zap} />
              <div className="max-h-[320px] min-h-[160px] overflow-y-auto">
                <ThreatFeed alerts={alerts} limit={20} showMode={false} dense emptyTitle="No simulation alerts yet" emptyMessage="Run a scenario — expected detections appear here within seconds." />
              </div>
            </Card>
            <Card>
              <CardHeader title="Scenarios" subtitle="Each one exercises specific detection modules" icon={FlaskConical} />
              <div className="max-h-[320px] overflow-y-auto">
                {scenarios.loading ? (
                  <SkeletonRows rows={4} />
                ) : scenarios.error ? (
                  <ErrorState compact error={scenarios.error} onRetry={scenarios.refetch} />
                ) : (
                  <ul className="divide-y divide-line/70">
                    {list.map((s) => (
                      <li key={s.id} className="px-4 py-3">
                        <div className="flex items-start gap-3">
                          <div className="min-w-0 flex-1">
                            <p className="flex items-center gap-2 text-[13px] font-medium text-fg">
                              {s.name}
                              {s.id === 'mixed' && <Badge cssVar="--ns-accent">DEMO</Badge>}
                            </p>
                            <p className="mt-0.5 text-[12px] text-fg-3">{s.description}</p>
                            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                              <span className="inline-flex items-center gap-1 text-[11px] text-fg-3">
                                <Clock size={11} aria-hidden="true" />
                                {s.continuous || s.duration_seconds == null ? 'Continuous' : `~${formatDuration(s.duration_seconds)} at 1×`}
                              </span>
                              {(s.expected_detections || []).map((t) => (
                                <Badge key={t} cssVar="--ns-high">
                                  {THREAT_TYPE_LABELS[t] || t}
                                </Badge>
                              ))}
                            </div>
                          </div>
                          <Button size="sm" icon={Play} onClick={() => run(s.id)} loading={busy === s.id} disabled={Boolean(runBlockReason) || formInvalid} title={runBlockReason || undefined}>
                            Run
                          </Button>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </Card>
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={resetOpen}
        onClose={() => setResetOpen(false)}
        onConfirm={reset}
        loading={resetting}
        title="Reset simulation data?"
        confirmLabel="Delete simulation data"
        message="This permanently deletes all SIMULATION events, alerts, notes, devices, sessions and traffic snapshots. Live data and settings are kept."
      />
    </div>
  );
}
