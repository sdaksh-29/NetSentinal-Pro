import { Link } from 'react-router-dom';
import { Area, AreaChart, CartesianGrid, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, ArrowDownLeft, ArrowUpRight, Info, ShieldAlert } from 'lucide-react';
import { api } from '../../lib/api';
import { DEVICE_TYPE_LABELS, THREAT_TYPE_LABELS } from '../../lib/constants';
import { formatBytes, formatChartTime, formatDateTime, formatEndpoint, formatNumber, formatRelative, formatTime } from '../../lib/format';
import { axisProps, useThemeColors } from '../../lib/themeColors';
import { useApiQuery } from '../../hooks/useApiQuery';
import { ChartFrame, ChartTooltip } from '../charts/Charts';
import { DeviceStatusBadge, ModeBadge, ProtocolBadge, SeverityBadge, AlertStatusBadge } from '../ui/Badge';
import { SkeletonRows } from '../ui/Card';
import { ErrorState } from '../ui/EmptyState';
import { Drawer } from '../ui/Overlay';

function Block({ title, icon: Icon, children, aside }) {
  return (
    <section className="border-b border-line px-5 py-4">
      <div className="mb-2.5 flex items-center justify-between">
        <h3 className="flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-2 uppercase">
          {Icon && <Icon size={13} aria-hidden="true" />}
          {title}
        </h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

function ActivityChart({ data }) {
  const colors = useThemeColors();
  const axis = axisProps(colors);
  return (
    <ChartFrame height={140} label="Device activity over time">
      <AreaChart data={data} margin={{ top: 6, right: 6, bottom: 0, left: -20 }}>
        <defs>
          <linearGradient id="ns-dev-grad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors.accent} stopOpacity={0.4} />
            <stop offset="100%" stopColor={colors.accent} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="t" {...axis} tickFormatter={(v) => formatChartTime(v)} minTickGap={40} />
        <YAxis {...axis} allowDecimals={false} width={44} />
        <Tooltip content={<ChartTooltip labelFormatter={(v) => formatDateTime(v)} valueFormatter={(v) => `${formatNumber(v)} events`} />} />
        <Area type="monotone" dataKey="events" name="Events" stroke={colors.accent} fill="url(#ns-dev-grad)" strokeWidth={1.5} isAnimationActive={false} dot={false} />
      </AreaChart>
    </ChartFrame>
  );
}

/** Device details drawer (GET /api/devices/{id}). */
export default function DeviceDrawer({ deviceId, open, onClose }) {
  const q = useApiQuery((signal) => api.device(deviceId, { signal }), [deviceId], { enabled: open && deviceId != null });
  const d = q.data && String(q.data.id) === String(deviceId) ? q.data : null;

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width={640}
      title={d ? d.ip : `Device #${deviceId ?? ''}`}
      subtitle={
        d ? (
          <span className="flex flex-wrap items-center gap-1.5">
            <DeviceStatusBadge status={d.status} />
            <ModeBadge mode={d.mode} />
            <span>{DEVICE_TYPE_LABELS[d.device_type] || 'Unknown'}</span>
            {d.hostname && <span className="mono text-fg-2">· {d.hostname}</span>}
          </span>
        ) : null
      }
    >
      {q.loading && !d ? (
        <SkeletonRows rows={8} />
      ) : q.error && !d ? (
        <ErrorState error={q.error} onRetry={q.refetch} title={q.error.code === 'NOT_FOUND' ? 'Device not found' : undefined} />
      ) : d ? (
        <div className="text-[13px]">
          <Block title="Identity">
            <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5 text-[12px]">
              <dt className="text-fg-3">IP address</dt>
              <dd className="mono text-fg">{d.ip}</dd>
              <dt className="text-fg-3">Label</dt>
              <dd className="text-fg">{d.mode === 'SIMULATION' && d.hostname ? d.hostname : <span className="text-fg-3">— (not claimed for live devices)</span>}</dd>
              <dt className="text-fg-3">Device type</dt>
              <dd className="text-fg">
                {DEVICE_TYPE_LABELS[d.device_type] || 'Unknown'}
                {d.type_basis && <span className="block text-[11px] text-fg-3">Inferred from: {d.type_basis}</span>}
              </dd>
              <dt className="text-fg-3">Network</dt>
              <dd className="text-fg">{d.is_internal ? 'Internal (monitored network)' : 'External'}</dd>
              <dt className="text-fg-3">First seen</dt>
              <dd className="mono text-fg">{formatDateTime(d.first_seen)}</dd>
              <dt className="text-fg-3">Last seen</dt>
              <dd className="mono text-fg">
                {formatDateTime(d.last_seen)} <span className="text-fg-3">({formatRelative(d.last_seen)})</span>
              </dd>
            </dl>
            <p className="mt-3 flex items-start gap-2 text-[11px] text-fg-3">
              <Info size={12} className="mt-0.5 flex-none" aria-hidden="true" />
              Device identity is inferred from observed traffic; MAC addresses / hostnames are not claimed for live devices.
            </p>
          </Block>

          <Block title="Traffic">
            <div className="grid grid-cols-2 gap-2 text-[12px] sm:grid-cols-4">
              {[
                ['Packets sent', formatNumber(d.packets_sent)],
                ['Packets received', formatNumber(d.packets_received)],
                ['Bytes sent', formatBytes(d.bytes_sent)],
                ['Bytes received', formatBytes(d.bytes_received)],
              ].map(([k, v]) => (
                <div key={k} className="rounded-lg border border-line bg-panel px-3 py-2">
                  <div className="text-[11px] text-fg-3">{k}</div>
                  <div className="mono text-[14px] font-semibold text-fg">{v}</div>
                </div>
              ))}
            </div>
          </Block>

          <Block title="Activity" icon={Activity}>
            {Array.isArray(d.activity) && d.activity.length > 1 ? <ActivityChart data={d.activity} /> : <p className="text-[12px] text-fg-3">Not enough activity samples to chart yet.</p>}
          </Block>

          <Block title={`Peers (${(d.peers || []).length})`}>
            {(d.peers || []).length === 0 ? (
              <p className="text-[12px] text-fg-3">No peer relationships recorded.</p>
            ) : (
              <table className="table table-compact">
                <thead>
                  <tr>
                    <th scope="col">Peer</th>
                    <th scope="col">Relationship</th>
                    <th scope="col" className="text-right">
                      {d.peers.some((p) => p.packets != null) ? 'Packets' : 'Events'}
                    </th>
                    <th scope="col" className="text-right">
                      Bytes
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.peers.map((p) => (
                    <tr key={`${p.ip}-${p.direction}`}>
                      <td className="mono">{p.ip}</td>
                      <td>
                        {p.direction === 'outbound' ? (
                          <span className="inline-flex items-center gap-1 text-accent-2">
                            <ArrowUpRight size={12} aria-hidden="true" /> {d.ip} → peer (source)
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-warn">
                            <ArrowDownLeft size={12} aria-hidden="true" /> peer → {d.ip} (destination)
                          </span>
                        )}
                      </td>
                      <td className="mono text-right">{formatNumber(p.packets ?? p.events)}</td>
                      <td className="mono text-right">{formatBytes(p.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Block>

          <Block
            title={`Related alerts (${(d.alerts || []).length})`}
            icon={ShieldAlert}
            aside={
              <Link to={`/threats/history?search=${encodeURIComponent(d.ip)}${d.mode ? `&mode=${d.mode}` : ''}`} className="text-[12px] font-medium text-accent hover:underline">
                View in Threat History →
              </Link>
            }
          >
            {(d.alerts || []).length === 0 ? (
              <p className="text-[12px] text-fg-3">No alerts involve this device.</p>
            ) : (
              <ul className="space-y-1.5">
                {d.alerts.map((a) => (
                  <li key={a.id}>
                    <Link to={`/threats/history?alert=${encodeURIComponent(a.id)}`} className="flex items-center gap-2 rounded-md border border-line px-3 py-2 text-[12px] hover:border-line-strong hover:bg-hover">
                      <SeverityBadge severity={a.severity} score={a.risk_score} />
                      <span className="min-w-0 flex-1 truncate text-fg">{THREAT_TYPE_LABELS[a.threat_type] || a.threat_type}</span>
                      <AlertStatusBadge status={a.status} />
                      <span className="mono text-fg-3">{formatRelative(a.detected_at)}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Block>

          <Block title={`Recent events (${(d.recent_events || []).length})`}>
            {(d.recent_events || []).length === 0 ? (
              <p className="text-[12px] text-fg-3">No stored events for this device.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="table table-compact">
                  <thead>
                    <tr>
                      <th scope="col">Time</th>
                      <th scope="col">Proto</th>
                      <th scope="col">Source → Destination</th>
                      <th scope="col" className="text-right">
                        Size
                      </th>
                      <th scope="col">Info</th>
                    </tr>
                  </thead>
                  <tbody className="mono text-[11px]">
                    {d.recent_events.map((e) => (
                      <tr key={e.id}>
                        <td className="whitespace-nowrap text-fg-3">{formatTime(e.timestamp)}</td>
                        <td>
                          <ProtocolBadge protocol={e.protocol} />
                        </td>
                        <td className="whitespace-nowrap">
                          {formatEndpoint(e.src_ip, e.src_port)} → {formatEndpoint(e.dst_ip, e.dst_port)}
                        </td>
                        <td className="text-right">{formatNumber(e.size)}</td>
                        <td className="max-w-[200px] truncate text-fg-3" title={e.info || ''}>
                          {e.info || e.dns_query || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Block>
        </div>
      ) : null}
    </Drawer>
  );
}
