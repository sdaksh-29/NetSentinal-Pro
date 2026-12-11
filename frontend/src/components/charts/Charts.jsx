import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PROTOCOLS } from '../../lib/constants';
import { formatBps, formatBytes, formatChartTime, formatCompact, formatNumber, formatPercent } from '../../lib/format';
import { axisProps, useThemeColors } from '../../lib/themeColors';

/** Dark tooltip used by every chart. */
export function ChartTooltip({ active, payload, label, labelFormatter, valueFormatter }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-lg border border-line-strong bg-elevated px-3 py-2 text-[11px] shadow-xl">
      {label != null && <div className="mono mb-1 text-fg-2">{labelFormatter ? labelFormatter(label, payload) : label}</div>}
      {payload.map((p) => (
        <div key={p.dataKey ?? p.name} className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-sm" style={{ background: p.color || (p.payload && p.payload.fill) }} aria-hidden="true" />
          <span className="text-fg-2">{p.name}</span>
          <span className="mono ml-auto pl-3 text-fg">{valueFormatter ? valueFormatter(p.value, p.name, p) : formatNumber(p.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function ChartFrame({ height = 220, children, label }) {
  return (
    <div style={{ height }} className="w-full min-w-0" role="img" aria-label={label}>
      <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 320, height }}>
        {children}
      </ResponsiveContainer>
    </div>
  );
}

function compactBps(v) {
  if (v >= 1e9) return `${(v / 1e9).toFixed(1)}G`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)}K`;
  return String(Math.round(v));
}

/** Real-time traffic from the WebSocket series: packets/s or inbound/outbound throughput. */
export function LiveTrafficChart({ series, metric = 'packets', height = 220 }) {
  const colors = useThemeColors();
  const axis = axisProps(colors);
  const data = series.map((p) => ({
    t: p.t,
    packets: p.packets ?? 0,
    inbound: (p.inbound_bytes ?? 0) * 8,
    outbound: (p.outbound_bytes ?? 0) * 8,
  }));
  const isPackets = metric === 'packets';
  return (
    <ChartFrame height={height} label={isPackets ? 'Packets per second (real-time)' : 'Throughput, inbound and outbound (real-time)'}>
      <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
        <defs>
          <linearGradient id="ns-grad-a" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors.accent} stopOpacity={0.45} />
            <stop offset="100%" stopColor={colors.accent} stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="ns-grad-b" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colors.accent2} stopOpacity={0.4} />
            <stop offset="100%" stopColor={colors.accent2} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="t" {...axis} tickFormatter={(v) => formatChartTime(v, { withSeconds: true })} minTickGap={48} />
        <YAxis {...axis} width={52} tickFormatter={isPackets ? (v) => formatCompact(v) : compactBps} allowDecimals={false} />
        <Tooltip
          cursor={{ stroke: colors.grid }}
          content={
            <ChartTooltip
              labelFormatter={(v) => formatChartTime(v, { withSeconds: true })}
              valueFormatter={(v) => (isPackets ? `${formatNumber(v)} pkt/s` : formatBps(v))}
            />
          }
        />
        {isPackets ? (
          <Area type="monotone" dataKey="packets" name="Packets/s" stroke={colors.accent} strokeWidth={1.6} fill="url(#ns-grad-a)" isAnimationActive={false} dot={false} />
        ) : (
          <>
            <Area type="monotone" dataKey="inbound" name="Inbound" stroke={colors.accent} strokeWidth={1.4} fill="url(#ns-grad-a)" isAnimationActive={false} dot={false} />
            <Area type="monotone" dataKey="outbound" name="Outbound" stroke={colors.accent2} strokeWidth={1.4} fill="url(#ns-grad-b)" isAnimationActive={false} dot={false} />
          </>
        )}
      </AreaChart>
    </ChartFrame>
  );
}

/** Protocol distribution donut with legend (TCP/UDP/ICMP/DNS/OTHER). */
export function ProtocolDonut({ protocols, size = 180, animate = true }) {
  const colors = useThemeColors();
  const data = PROTOCOLS.map((p) => ({ name: p, value: Number(protocols && protocols[p]) || 0, fill: colors.protocol[p] }));
  const total = data.reduce((n, d) => n + d.value, 0);
  return (
    <div className="flex items-center gap-5">
      <div className="relative flex-none" style={{ width: size, height: size }}>
        <ChartFrame height={size} label={`Protocol distribution of ${total} packets`}>
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius="64%" outerRadius="94%" paddingAngle={total > 0 ? 2 : 0} stroke="none" isAnimationActive={animate}>
              {data.map((d) => (
                <Cell key={d.name} fill={d.fill} />
              ))}
            </Pie>
            <Tooltip content={<ChartTooltip valueFormatter={(v) => `${formatNumber(v)} (${formatPercent(total ? v / total : 0, 1)})`} />} />
          </PieChart>
        </ChartFrame>
        <div className="pointer-events-none absolute inset-0 grid place-items-center text-center">
          <div>
            <div className="mono text-[16px] font-semibold text-fg">{formatCompact(total)}</div>
            <div className="text-[10px] text-fg-3">packets</div>
          </div>
        </div>
      </div>
      <ul className="min-w-0 flex-1 space-y-1.5 text-[12px]">
        {data.map((d) => (
          <li key={d.name} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 flex-none rounded-sm" style={{ background: d.fill }} aria-hidden="true" />
            <span className="text-fg-2">{d.name}</span>
            <span className="mono ml-auto text-fg">{formatNumber(d.value)}</span>
            <span className="mono w-11 text-right text-fg-3">{formatPercent(total ? d.value / total : 0, 0)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bar list for top talkers (CSS bars, crisp and accessible). */
export function TopList({
  items,
  valueKey = 'packets',
  valueLabel = 'pkts',
  secondaryKey,
  secondaryFormat = formatBytes,
  limit = 6,
  color = 'var(--ns-accent)',
  onSelect,
  emptyText = 'No data',
}) {
  const rows = (items || []).slice(0, limit);
  const max = Math.max(1, ...rows.map((r) => Number(r[valueKey]) || 0));
  if (rows.length === 0) return <p className="px-1 py-4 text-center text-[12px] text-fg-3">{emptyText}</p>;
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => {
        const v = Number(r[valueKey]) || 0;
        const content = (
          <>
            <div className="flex items-center justify-between gap-2 text-[12px]">
              <span className="mono truncate text-fg">{r.ip}</span>
              <span className="mono flex-none text-fg-2">
                {formatNumber(v)} <span className="text-fg-3">{valueLabel}</span>
                {secondaryKey && r[secondaryKey] != null && <span className="text-fg-3"> · {secondaryFormat(r[secondaryKey])}</span>}
              </span>
            </div>
            <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-elevated">
              <div className="h-full rounded-full" style={{ width: `${Math.max(2, (v / max) * 100)}%`, background: color }} />
            </div>
          </>
        );
        return (
          <li key={r.ip}>
            {onSelect ? (
              <button type="button" className="block w-full rounded-md px-1 py-0.5 text-left hover:bg-hover/60" onClick={() => onSelect(r.ip)}>
                {content}
              </button>
            ) : (
              content
            )}
          </li>
        );
      })}
    </ul>
  );
}

/** Bar chart for categorical counts. data = [{ name, value, fill? }] */
export function CategoryBarChart({ data, height = 220, color, valueLabel = 'alerts', layout = 'horizontal', categoryWidth = 130 }) {
  const colors = useThemeColors();
  const axis = axisProps(colors);
  const vertical = layout === 'vertical';
  return (
    <ChartFrame height={height} label={`Bar chart of ${valueLabel}`}>
      <BarChart data={data} layout={vertical ? 'vertical' : 'horizontal'} margin={{ top: 8, right: 12, bottom: 0, left: vertical ? 4 : -12 }}>
        <CartesianGrid stroke={colors.grid} strokeDasharray="3 3" vertical={vertical} horizontal={!vertical} />
        {vertical ? (
          <>
            <XAxis type="number" {...axis} allowDecimals={false} />
            <YAxis type="category" dataKey="name" {...axis} width={categoryWidth} />
          </>
        ) : (
          <>
            <XAxis dataKey="name" {...axis} interval={0} />
            <YAxis {...axis} allowDecimals={false} width={44} />
          </>
        )}
        <Tooltip cursor={{ fill: 'rgba(59,130,246,0.08)' }} content={<ChartTooltip valueFormatter={(v) => `${formatNumber(v)} ${valueLabel}`} />} />
        <Bar dataKey="value" name={valueLabel} radius={vertical ? [0, 4, 4, 0] : [4, 4, 0, 0]} maxBarSize={36} isAnimationActive={false}>
          {data.map((d) => (
            <Cell key={d.name} fill={d.fill || color || colors.accent} />
          ))}
        </Bar>
      </BarChart>
    </ChartFrame>
  );
}
