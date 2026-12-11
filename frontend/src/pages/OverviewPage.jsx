import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, AlertTriangle, Boxes, Flame, Gauge, MonitorSmartphone, ShieldAlert, Siren } from 'lucide-react';
import { api } from '../lib/api';
import { formatBps, formatCompact, formatNumber, formatRate, formatRelative } from '../lib/format';
import { sourceAdjective, topologyEmptyMessage, topologySubtitle } from '../lib/modeText';
import { useApiQuery } from '../hooks/useApiQuery';
import { useActiveMode, useModeAlerts } from '../hooks/useModes';
import { useDebouncedValue } from '../hooks/useTime';
import { useAlertVersion, useResetVersion, useSeries, useStats, useTopology } from '../store/wsStore';
import MetricCard from '../components/MetricCard';
import SystemHealthPanel from '../components/SystemHealthPanel';
import ThreatFeed from '../components/ThreatFeed';
import TopologyView from '../components/topology/TopologyView';
import { LiveTrafficChart, ProtocolDonut } from '../components/charts/Charts';
import { PageHeader, SimulationBanner } from '../components/SimulationBanner';
import { Card, CardHeader } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { ModeBadge } from '../components/ui/Badge';
import { SegmentedControl } from '../components/ui/Tabs';

/**
 * Security overview. View mode = the active mode, else the mode of the most
 * recent session (backend default); the operator can switch with the control.
 */
export default function OverviewPage() {
  const activeMode = useActiveMode();
  const [override, setOverride] = useState(null);
  const requested = override || activeMode || undefined;

  const alertVersion = useDebouncedValue(useAlertVersion(), 1000);
  const resetVersion = useResetVersion();
  const overview = useApiQuery((signal) => api.overview(requested, { signal }), [requested, alertVersion, resetVersion], {
    refreshMs: activeMode ? 3000 : 15000,
  });

  const viewMode = override || activeMode || (overview.data && overview.data.mode) || 'LIVE';
  const stats = useStats(viewMode);
  const series = useSeries(viewMode);
  const topology = useTopology(viewMode);
  const alerts = useModeAlerts(viewMode);
  const isActiveView = activeMode === viewMode;
  const d = overview.data && overview.data.mode === viewMode ? overview.data : null;
  const totals = d ? d.totals : null;
  const loading = overview.loading && !d;

  const pps = isActiveView && stats ? stats.packets_per_second : d ? d.rates.packets_per_second : null;
  const bps = isActiveView && stats ? stats.throughput_bps : d ? d.rates.throughput_bps : null;
  const [trafficMetric, setTrafficMetric] = useState('packets');

  const recentSeries = useMemo(() => series.slice(-180), [series]);
  const hasAnyData = totals && (totals.packets_analyzed > 0 || totals.alerts_total > 0 || totals.devices_monitored > 0);

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader
        description={
          <span className="inline-flex flex-wrap items-center gap-2">
            Showing <ModeBadge mode={viewMode} idle={!isActiveView} /> data{' '}
            <span className="text-fg-3">
              {override ? '(manually selected)' : activeMode ? '(active mode)' : overview.error && !overview.data ? '(backend unreachable — mode unknown)' : '(most recent session)'}
            </span>
            {d && d.session && (
              <span className="text-fg-3">
                · session #{d.session.id} {d.session.status === 'RUNNING' ? 'running' : `ended ${formatRelative(d.session.ended_at)}`}
              </span>
            )}
          </span>
        }
        actions={
          <SegmentedControl
            label="Data shown"
            size="md"
            value={override || 'AUTO'}
            onChange={(v) => setOverride(v === 'AUTO' ? null : v)}
            options={[
              { value: 'AUTO', label: 'Auto', title: 'Active mode, else the most recent session' },
              { value: 'LIVE', label: 'Live' },
              { value: 'SIMULATION', label: 'Simulation' },
            ]}
          />
        }
      />

      {viewMode === 'SIMULATION' && <SimulationBanner />}

      {overview.error && !d ? (
        <Card>
          <ErrorState error={overview.error} onRetry={overview.refetch} />
        </Card>
      ) : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-12 2xl:grid-cols-7">
          <MetricCard
            className="md:col-span-3 2xl:col-span-1"
            label="Packets analyzed"
            icon={Boxes}
            loading={loading}
            value={formatCompact(totals?.packets_analyzed)}
            sub={totals ? `${formatNumber(totals.packets_analyzed)} total` : null}
          />
          <MetricCard
            className="md:col-span-3 2xl:col-span-1"
            label="Total alerts"
            icon={ShieldAlert}
            loading={loading}
            value={formatNumber(totals?.alerts_total)}
            sub={totals ? `${formatNumber(totals.events_stored)} events stored` : null}
          />
          <MetricCard
            className="md:col-span-3 2xl:col-span-1"
            label="Active threats"
            icon={AlertTriangle}
            tone="--ns-high"
            loading={loading}
            value={formatNumber(totals?.active_threats)}
            emphasize={Boolean(totals && totals.active_threats > 0)}
            sub="Open or acknowledged"
          />
          <MetricCard
            className="md:col-span-3 2xl:col-span-1"
            label="Critical threats"
            icon={Siren}
            tone="--ns-crit"
            loading={loading}
            value={formatNumber(totals?.critical_threats)}
            emphasize={Boolean(totals && totals.critical_threats > 0)}
            sub="Active CRITICAL alerts"
          />
          <MetricCard
            className="md:col-span-4 2xl:col-span-1"
            label="Devices monitored"
            icon={MonitorSmartphone}
            tone="--ns-accent-2"
            loading={loading}
            value={formatNumber(totals?.devices_monitored)}
            sub="Observed IP addresses"
          />
          <MetricCard
            className="md:col-span-4 2xl:col-span-1"
            label="Throughput"
            icon={Gauge}
            tone="--ns-ok"
            loading={loading && pps == null}
            value={formatBps(bps)}
            sub={isActiveView ? `${sourceAdjective(viewMode)}, last second` : 'Idle — nothing running in this mode'}
          />
          <MetricCard
            className="md:col-span-4 2xl:col-span-1"
            label="Packets / s"
            icon={Activity}
            tone="--ns-ok"
            loading={loading && pps == null}
            value={formatRate(pps)}
            sub={isActiveView ? `${sourceAdjective(viewMode)}, last second` : 'Idle — nothing running in this mode'}
          />
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="flex flex-col overflow-hidden xl:col-span-8">
          <CardHeader
            title="Network topology"
            subtitle={topologySubtitle(viewMode)}
            icon={Boxes}
            actions={
              <Link to="/network" className="btn btn-ghost btn-sm">
                Open Live Network →
              </Link>
            }
          />
          <div className="h-[420px] p-2">
            <TopologyView topology={topology} mode={viewMode} compact emptyMessage={topologyEmptyMessage(viewMode)} />
          </div>
        </Card>

        <Card className="flex flex-col xl:col-span-4">
          <CardHeader
            title="Real-time threat feed"
            subtitle={`${viewMode === 'LIVE' ? 'Live' : 'Simulation'} alerts, newest first`}
            icon={Flame}
            actions={
              <Link to="/threats/history" className="btn btn-ghost btn-sm">
                History →
              </Link>
            }
          />
          <div className="max-h-[420px] min-h-0 flex-1 overflow-y-auto">
            <ThreatFeed alerts={alerts} limit={12} showMode={false} emptyMessage={hasAnyData ? 'No alerts for this mode in the real-time feed (see Threat History for older alerts).' : undefined} />
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-5">
          <CardHeader
            title="Traffic rate"
            subtitle={isActiveView ? `${sourceAdjective(viewMode)} traffic, one point per second` : `Last ${viewMode === 'SIMULATION' ? 'simulation' : 'capture'} session (not running now)`}
            icon={Activity}
            actions={
              <SegmentedControl
                label="Traffic metric"
                value={trafficMetric}
                onChange={setTrafficMetric}
                options={[
                  { value: 'packets', label: 'Packets' },
                  { value: 'bandwidth', label: 'Bandwidth' },
                ]}
              />
            }
          />
          <div className="p-3">
            {recentSeries.length > 1 ? (
              <LiveTrafficChart series={recentSeries} metric={trafficMetric} height={230} />
            ) : (
              <EmptyState compact title="No traffic data yet" />
            )}
          </div>
        </Card>

        <Card className="xl:col-span-3">
          <CardHeader title="Protocol distribution" subtitle={stats ? `Session #${stats.session_id ?? '—'}` : 'Current session'} icon={Gauge} />
          <div className="p-4">
            {stats && stats.packets_total > 0 ? (
              <ProtocolDonut protocols={stats.protocols} size={170} animate={false} />
            ) : (
              <EmptyState compact title="No packets in this session" showSourceActions={false} message="Protocol shares appear once traffic is processed." />
            )}
          </div>
        </Card>

        <SystemHealthPanel className="xl:col-span-4" />
      </div>
    </div>
  );
}
