import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { BookOpenCheck, Calculator, ChartColumn, Crosshair, Flame, ListChecks, Radar, Settings2, Timer } from 'lucide-react';
import { api } from '../lib/api';
import { SEVERITIES, THREAT_MODULES, THREAT_TYPES, THREAT_TYPE_LABELS } from '../lib/constants';
import { formatNumber } from '../lib/format';
import { severityColor, useThemeColors } from '../lib/themeColors';
import { useApiQuery } from '../hooks/useApiQuery';
import { useModeAlerts } from '../hooks/useModes';
import { useDebouncedValue } from '../hooks/useTime';
import { refreshSettings, useRules, useSettingsState } from '../store/settingsStore';
import { useAlertVersion, useResetVersion } from '../store/wsStore';
import ThreatFeed from '../components/ThreatFeed';
import ThreatTimeline from '../components/ThreatTimeline';
import { CategoryBarChart } from '../components/charts/Charts';
import { PageHeader, SimulationBanner } from '../components/SimulationBanner';
import { Badge, SeverityBadge } from '../components/ui/Badge';
import { Card, CardHeader, SkeletonRows } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { SegmentedControl } from '../components/ui/Tabs';

const RANGES = [
  { value: '1h', label: '1h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
  { value: '30d', label: '30d' },
];

function paramSummary(rule) {
  const schema = rule.param_schema || {};
  return Object.entries(rule.params || {})
    .map(([k, v]) => `${(schema[k] && schema[k].label) || k}: ${v}`)
    .join(' · ');
}

/** "How the risk score works" explainer (rule-based, not ML). */
function RiskScoreExplainer() {
  const rows = [
    { factor: 'Base score of the rule that fired', points: '35 – 60' },
    { factor: 'Intensity: +10 per doubling of the threshold', points: 'max +30' },
    { factor: 'Source is outside the monitored network', points: '+10' },
    { factor: 'Target is a server / router / gateway', points: '+5' },
    { factor: 'Same alert repeated ≥ 3 times', points: '+5' },
  ];
  const bands = [
    { sev: 'LOW', range: '0 – 39' },
    { sev: 'MEDIUM', range: '40 – 59' },
    { sev: 'HIGH', range: '60 – 79' },
    { sev: 'CRITICAL', range: '80 – 100' },
  ];
  return (
    <Card>
      <CardHeader title="How the risk score works" subtitle="Transparent and rule-based — not a machine-learning probability" icon={Calculator} />
      <div className="space-y-4 p-4 text-[12px]">
        <p className="text-fg-2">
          Every alert gets a score from 0 to 100 that is the sum of the factors below (capped at 100). Each alert stores its own breakdown, visible in Threat History → alert details.
        </p>
        <table className="table table-compact">
          <thead>
            <tr>
              <th scope="col">Factor</th>
              <th scope="col" className="text-right">
                Points
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.factor}>
                <td className="text-fg-2">{r.factor}</td>
                <td className="mono text-right text-fg">{r.points}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div>
          <p className="section-label mb-2">Severity bands</p>
          <div className="grid grid-cols-4 gap-2">
            {bands.map((b) => (
              <div key={b.sev} className="rounded-lg border border-line bg-panel px-2 py-2 text-center">
                <SeverityBadge severity={b.sev} />
                <div className="mono mt-1 text-[11px] text-fg-2">{b.range}</div>
              </div>
            ))}
          </div>
        </div>
        <p className="text-[11px] text-fg-3">
          Example: port scan (base 50) of 17 ports vs threshold 10 (1.7×, less than one doubling → +0) from an external source (+10) against a server (+5) = 65 → HIGH.
          Alerts are indicators that require analyst verification.
        </p>
      </div>
    </Card>
  );
}

/** Detection modules A–F with rule status and thresholds (from /api/settings). */
function DetectionModules() {
  const rules = useRules();
  const settings = useSettingsState();
  const grouped = useMemo(() => {
    const g = new Map(THREAT_TYPES.map((t) => [t, []]));
    for (const r of rules || []) {
      if (!g.has(r.threat_type)) g.set(r.threat_type, []);
      g.get(r.threat_type).push(r);
    }
    return Array.from(g.entries()).filter(([, list]) => list.length > 0);
  }, [rules]);

  return (
    <Card>
      <CardHeader
        title="Detection modules"
        subtitle="Rule-based detectors and their current thresholds"
        icon={ListChecks}
        actions={
          <Link to="/settings?tab=detection" className="btn btn-ghost btn-sm">
            <Settings2 size={13} aria-hidden="true" /> Configure
          </Link>
        }
      />
      {!rules ? (
        settings.status === 'error' ? (
          <ErrorState compact error={settings.error} onRetry={refreshSettings} title="Could not load detection rules" />
        ) : (
          <SkeletonRows rows={4} />
        )
      ) : (
        <ul className="divide-y divide-line/70">
          {grouped.map(([type, list]) => {
            const mod = THREAT_MODULES[type] || { letter: '?', name: type };
            const enabled = list.filter((r) => r.enabled).length;
            return (
              <li key={type} className="px-4 py-3">
                <div className="flex items-center gap-2">
                  <span className="mono grid h-6 w-6 place-items-center rounded-md border border-line-strong bg-elevated text-[11px] font-bold text-accent">{mod.letter}</span>
                  <span className="text-[13px] font-medium text-fg">{mod.name}</span>
                  <span className="ml-auto text-[11px] text-fg-3">
                    {enabled}/{list.length} enabled
                  </span>
                </div>
                <ul className="mt-2 space-y-1.5 pl-8">
                  {list.map((r) => (
                    <li key={r.rule_id} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px]">
                      <Badge cssVar={r.enabled ? '--ns-ok' : '--ns-neutral'} dot>
                        {r.enabled ? 'ON' : 'OFF'}
                      </Badge>
                      <span className="text-fg">{r.name}</span>
                      <span className="mono text-[11px] text-fg-3">base {r.base_score}</span>
                      <span className="mono w-full truncate pl-[46px] text-[11px] text-fg-3" title={paramSummary(r)}>
                        {paramSummary(r)}
                      </span>
                    </li>
                  ))}
                </ul>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

/** Threat Intelligence: live feed, distributions, top suspicious IPs, detection modules, risk explainer. */
export default function ThreatIntelPage() {
  const navigate = useNavigate();
  const colors = useThemeColors();
  const [range, setRange] = useState('24h');
  const [mode, setMode] = useState('ALL');
  const alerts = useModeAlerts(mode);
  const alertVersion = useDebouncedValue(useAlertVersion(), 1500);
  const resetVersion = useResetVersion();
  const analytics = useApiQuery((signal) => api.analyticsThreats({ mode, range }, { signal }), [mode, range, alertVersion, resetVersion]);
  const a = analytics.data;

  const severityData = SEVERITIES.map((s) => ({ name: s, value: (a && a.by_severity && a.by_severity[s]) || 0, fill: severityColor(colors, s) }));
  const typeData = THREAT_TYPES.map((t) => ({ name: THREAT_TYPE_LABELS[t], value: (a && a.by_type && a.by_type[t]) || 0 }));

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader
        description="Real-time detections and historical threat statistics from the database."
        actions={
          <>
            <SegmentedControl label="Mode" size="md" value={mode} onChange={setMode} options={['ALL', 'LIVE', 'SIMULATION'].map((m) => ({ value: m, label: m === 'ALL' ? 'All modes' : m === 'LIVE' ? 'Live' : 'Simulation' }))} />
            <SegmentedControl label="Time range" size="md" value={range} onChange={setRange} options={RANGES} />
          </>
        }
      />
      {mode === 'SIMULATION' && <SimulationBanner />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="flex flex-col xl:col-span-5">
          <CardHeader title="Real-time threat feed" subtitle="Newest first · click to investigate" icon={Flame} />
          <div className="max-h-[560px] min-h-[200px] flex-1 overflow-y-auto">
            <ThreatFeed alerts={alerts} limit={40} showMode={mode === 'ALL'} />
          </div>
        </Card>

        <div className="space-y-4 xl:col-span-7">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader title="Severity distribution" subtitle={a ? `${formatNumber(a.total)} alerts · ${range}` : `Alerts · ${range}`} icon={ChartColumn} />
              <div className="p-3">
                {analytics.loading ? (
                  <SkeletonRows rows={4} />
                ) : analytics.error ? (
                  <ErrorState compact error={analytics.error} onRetry={analytics.refetch} />
                ) : a && a.has_data ? (
                  <CategoryBarChart data={severityData} height={220} valueLabel="alerts" />
                ) : (
                  <EmptyState compact title="No alerts in this period" />
                )}
              </div>
            </Card>
            <Card>
              <CardHeader title="Threat categories" subtitle="Alerts by detection module" icon={Crosshair} />
              <div className="p-3">
                {analytics.loading ? (
                  <SkeletonRows rows={4} />
                ) : analytics.error ? (
                  <ErrorState compact error={analytics.error} onRetry={analytics.refetch} />
                ) : a && a.has_data ? (
                  <CategoryBarChart data={typeData} height={220} valueLabel="alerts" layout="vertical" categoryWidth={140} />
                ) : (
                  <EmptyState compact title="No alerts in this period" showSourceActions={false} />
                )}
              </div>
            </Card>
          </div>

          <Card>
            <CardHeader title="Top suspicious source IPs" subtitle="Ranked by number of alerts in the selected period" icon={Radar} />
            {analytics.loading ? (
              <SkeletonRows rows={3} />
            ) : a && a.top_sources && a.top_sources.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">Source IP</th>
                      <th scope="col" className="text-right">
                        Alerts
                      </th>
                      <th scope="col">Max severity</th>
                      <th scope="col" className="text-right">
                        Max risk
                      </th>
                      <th scope="col">
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {a.top_sources.slice(0, 8).map((s) => (
                      <tr
                        key={s.ip}
                        className="row-click"
                        tabIndex={0}
                        onClick={() => navigate(`/threats/history?search=${encodeURIComponent(s.ip)}`)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') navigate(`/threats/history?search=${encodeURIComponent(s.ip)}`);
                        }}
                      >
                        <td className="mono">{s.ip}</td>
                        <td className="mono text-right">{formatNumber(s.alerts)}</td>
                        <td>
                          <SeverityBadge severity={s.max_severity} />
                        </td>
                        <td className="mono text-right">{s.max_risk_score ?? '—'}</td>
                        <td className="text-right text-[12px] text-accent">View alerts →</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState compact title="No suspicious sources in this period" showSourceActions={false} />
            )}
          </Card>
        </div>
      </div>

      <Card>
        <CardHeader title="Threat timeline" subtitle="Alerts from the real-time feed by detection time, stacked by severity" icon={Timer} />
        <div className="p-4">
          <ThreatTimeline alerts={alerts} />
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <DetectionModules />
        <RiskScoreExplainer />
      </div>

      <p className="flex items-center gap-2 text-[11px] text-fg-3">
        <BookOpenCheck size={12} aria-hidden="true" /> Detections use indicator language (“pattern consistent with …”). No host or domain is ever labelled malicious without analyst verification.
      </p>
    </div>
  );
}
