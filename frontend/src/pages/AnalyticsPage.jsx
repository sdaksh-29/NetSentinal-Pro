import { useMemo, useState } from 'react';
import { Area, AreaChart, Bar, CartesianGrid, ComposedChart, Legend, Line, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, ArrowDownToLine, ArrowLeftRight, ArrowUpFromLine, ChartArea, Network, PieChart, RefreshCw, Timer } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes, formatChartTime, formatCompact, formatDateTime, formatNumber } from '../lib/format';
import { axisProps, useThemeColors } from '../lib/themeColors';
import { useApiQuery } from '../hooks/useApiQuery';
import { useActiveMode } from '../hooks/useModes';
import { useResetVersion, useSeries } from '../store/wsStore';
import { ChartFrame, ChartTooltip, LiveTrafficChart, ProtocolDonut, TopList } from '../components/charts/Charts';
import { PageHeader, SimulationBanner } from '../components/SimulationBanner';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, SkeletonRows } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { ModeBadge } from '../components/ui/Badge';
import { SegmentedControl } from '../components/ui/Tabs';

const RANGES = ['15m', '1h', '6h', '24h', '7d'];

function legendFormatter(value) {
  return <span style={{ color: 'var(--ns-text-2)', fontSize: 12 }}>{value}</span>;
}

/** Traffic Analytics — historical charts from /api/analytics/traffic plus a live 2-minute window. */
export default function AnalyticsPage() {
  const colors = useThemeColors();
  const axis = axisProps(colors);
  const activeMode = useActiveMode();
  const resetVersion = useResetVersion();
  const [range, setRange] = useState('1h');
  const [mode, setMode] = useState('ALL');
  const q = useApiQuery((signal) => api.analyticsTraffic({ mode, range }, { signal }), [mode, range, resetVersion], { refreshMs: activeMode ? 30000 : 0 });
  const d = q.data;

  const liveMode = mode !== 'ALL' ? mode : activeMode || 'LIVE';
  const liveSeries = useSeries(liveMode);
  const live2min = useMemo(() => liveSeries.slice(-120), [liveSeries]);
  const withDate = range === '7d' || range === '24h';
  const tick = (v) => formatChartTime(v, { withDate: range === '7d' });

  const series = useMemo(() => (d && Array.isArray(d.series) ? d.series : []), [d]);
  const timeline = useMemo(() => (d && Array.isArray(d.activity_timeline) ? d.activity_timeline : []), [d]);
  const bucketLabel = d && d.bucket_seconds ? (d.bucket_seconds >= 3600 ? `${d.bucket_seconds / 3600} h` : d.bucket_seconds >= 60 ? `${d.bucket_seconds / 60} min` : `${d.bucket_seconds} s`) : null;

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader
        description={
          d && d.period_start
            ? `Stored traffic snapshots from ${formatDateTime(d.period_start)} to ${formatDateTime(d.period_end)}${bucketLabel ? ` · ${bucketLabel} buckets` : ''}.`
            : 'Historical traffic statistics from stored 10-second snapshots.'
        }
        actions={
          <>
            <SegmentedControl label="Mode" size="md" value={mode} onChange={setMode} options={['ALL', 'LIVE', 'SIMULATION'].map((m) => ({ value: m, label: m === 'ALL' ? 'All modes' : m === 'LIVE' ? 'Live' : 'Simulation' }))} />
            <SegmentedControl label="Time range" size="md" value={range} onChange={setRange} options={RANGES} />
            <Button icon={RefreshCw} onClick={q.refetch} loading={q.refreshing}>
              Refresh
            </Button>
          </>
        }
      />
      {mode === 'SIMULATION' && <SimulationBanner />}

      {q.loading && !d ? (
        <Card>
          <SkeletonRows rows={8} />
        </Card>
      ) : q.error && !d ? (
        <Card>
          <ErrorState error={q.error} onRetry={q.refetch} />
        </Card>
      ) : !d || !d.has_data ? (
        <Card>
          <EmptyState icon={ChartArea} title={`No traffic recorded in the last ${range}`} />
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[
              { label: 'Packets in period', value: formatCompact(d.totals && typeof d.totals.packets === 'number' ? d.totals.packets : series.reduce((n, p) => n + (p.packets || 0), 0)), icon: Activity },
              { label: 'Inbound', value: formatBytes(d.direction_totals?.inbound_bytes), icon: ArrowDownToLine },
              { label: 'Outbound', value: formatBytes(d.direction_totals?.outbound_bytes), icon: ArrowUpFromLine },
              { label: 'Internal', value: formatBytes(d.direction_totals?.internal_bytes), icon: ArrowLeftRight },
            ].map((m) => (
              <div key={m.label} className="card px-4 py-3">
                <div className="flex items-center gap-1.5 text-[12px] text-fg-3">
                  <m.icon size={13} aria-hidden="true" />
                  {m.label}
                </div>
                <div className="mono mt-1 text-[20px] font-semibold text-fg">{m.value}</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="xl:col-span-8">
              <CardHeader title="Traffic over time" subtitle="Packets (bars) and bytes (line) per bucket" icon={ChartArea} />
              <div className="p-3">
                <ChartFrame height={280} label="Traffic over time: packets and bytes">
                  <ComposedChart data={series} margin={{ top: 8, right: 4, bottom: 0, left: -8 }}>
                    <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="t" {...axis} tickFormatter={tick} minTickGap={40} />
                    <YAxis yAxisId="p" {...axis} width={52} tickFormatter={(v) => formatCompact(v)} />
                    <YAxis yAxisId="b" orientation="right" {...axis} width={64} tickFormatter={(v) => formatBytes(v, { decimals: 0 })} />
                    <Tooltip
                      content={
                        <ChartTooltip
                          labelFormatter={(v) => formatDateTime(v)}
                          valueFormatter={(v, name) => (name === 'Bytes' ? formatBytes(v) : `${formatNumber(v)} packets`)}
                        />
                      }
                    />
                    <Legend formatter={legendFormatter} iconSize={10} />
                    <Bar yAxisId="p" dataKey="packets" name="Packets" fill={colors.accent} fillOpacity={0.75} radius={[2, 2, 0, 0]} maxBarSize={18} isAnimationActive={false} />
                    <Line yAxisId="b" type="monotone" dataKey="bytes" name="Bytes" stroke={colors.accent2} strokeWidth={1.6} dot={false} isAnimationActive={false} />
                  </ComposedChart>
                </ChartFrame>
              </div>
            </Card>
            <Card className="xl:col-span-4">
              <CardHeader title="Protocol distribution" subtitle={`Packets by protocol · ${range}`} icon={PieChart} />
              <div className="p-4">
                <ProtocolDonut protocols={d.protocol_totals} size={180} />
              </div>
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="xl:col-span-8">
              <CardHeader title="Incoming vs outgoing" subtitle="Bytes per bucket by direction (relative to the monitored network)" icon={ArrowLeftRight} />
              <div className="p-3">
                <ChartFrame height={240} label="Incoming versus outgoing bytes over time">
                  <AreaChart data={series} margin={{ top: 8, right: 8, bottom: 0, left: -4 }}>
                    <defs>
                      <linearGradient id="ns-an-in" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={colors.accent} stopOpacity={0.4} />
                        <stop offset="100%" stopColor={colors.accent} stopOpacity={0.02} />
                      </linearGradient>
                      <linearGradient id="ns-an-out" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={colors.warn} stopOpacity={0.35} />
                        <stop offset="100%" stopColor={colors.warn} stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="t" {...axis} tickFormatter={tick} minTickGap={40} />
                    <YAxis {...axis} width={64} tickFormatter={(v) => formatBytes(v, { decimals: 0 })} />
                    <Tooltip content={<ChartTooltip labelFormatter={(v) => formatDateTime(v)} valueFormatter={(v) => formatBytes(v)} />} />
                    <Legend formatter={legendFormatter} iconSize={10} />
                    <Area type="monotone" dataKey="inbound_bytes" name="Incoming" stroke={colors.accent} fill="url(#ns-an-in)" strokeWidth={1.5} isAnimationActive={false} dot={false} />
                    <Area type="monotone" dataKey="outbound_bytes" name="Outgoing" stroke={colors.warn} fill="url(#ns-an-out)" strokeWidth={1.5} isAnimationActive={false} dot={false} />
                  </AreaChart>
                </ChartFrame>
              </div>
            </Card>
            <Card className="xl:col-span-4">
              <CardHeader title="Top talkers" subtitle="Stored events by IP" icon={Network} />
              <div className="space-y-5 p-4">
                <div>
                  <p className="section-label mb-2">Top source IPs</p>
                  <TopList items={d.top_sources} valueKey="events" valueLabel="events" limit={5} />
                </div>
                <div>
                  <p className="section-label mb-2">Top destination IPs</p>
                  <TopList items={d.top_destinations} valueKey="events" valueLabel="events" limit={5} color="var(--ns-accent-2)" />
                </div>
              </div>
            </Card>
          </div>

          <Card>
            <CardHeader title="Network activity timeline" subtitle="Stored events (bars) vs alerts raised (line)" icon={Timer} />
            <div className="p-3">
              {timeline.length > 0 ? (
                <ChartFrame height={220} label="Events versus alerts over time">
                  <ComposedChart data={timeline} margin={{ top: 8, right: 4, bottom: 0, left: -8 }}>
                    <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="t" {...axis} tickFormatter={tick} minTickGap={40} />
                    <YAxis yAxisId="e" {...axis} width={52} tickFormatter={(v) => formatCompact(v)} allowDecimals={false} />
                    <YAxis yAxisId="a" orientation="right" {...axis} width={40} allowDecimals={false} />
                    <Tooltip content={<ChartTooltip labelFormatter={(v) => formatDateTime(v)} />} />
                    <Legend formatter={legendFormatter} iconSize={10} />
                    <Bar yAxisId="e" dataKey="events" name="Events" fill={colors.accent} fillOpacity={0.6} radius={[2, 2, 0, 0]} maxBarSize={18} isAnimationActive={false} />
                    <Line yAxisId="a" type="monotone" dataKey="alerts" name="Alerts" stroke={colors.crit} strokeWidth={1.8} dot={{ r: 2 }} isAnimationActive={false} />
                  </ComposedChart>
                </ChartFrame>
              ) : (
                <p className="py-6 text-center text-[12px] text-fg-3">No events stored in this period.</p>
              )}
            </div>
          </Card>
        </>
      )}

      <Card>
        <CardHeader
          title={liveMode === 'SIMULATION' ? 'Real-time simulation traffic (last 2 min)' : 'Real-time captured traffic (last 2 min)'}
          subtitle={withDate ? 'Real-time WebSocket statistics, independent of the range above' : 'Real-time WebSocket statistics, one point per second'}
          icon={Activity}
          actions={<ModeBadge mode={liveMode} />}
        />
        <div className="grid grid-cols-1 gap-4 p-3 lg:grid-cols-2">
          {live2min.length > 1 ? (
            <>
              <LiveTrafficChart series={live2min} metric="packets" height={200} />
              <LiveTrafficChart series={live2min} metric="bandwidth" height={200} />
            </>
          ) : (
            <div className="lg:col-span-2">
              <EmptyState compact title={`No live ${liveMode === 'LIVE' ? 'capture' : 'simulation'} statistics`} message={activeMode ? 'Waiting for the first statistics…' : 'Nothing is running right now.'} />
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
