import { useMemo, useRef, useState } from 'react';
import { Activity } from 'lucide-react';
import { SEVERITIES } from '../lib/constants';
import { formatChartTime, formatTime } from '../lib/format';
import { TIMELINE_WINDOWS, bucketAlerts } from '../lib/timeline';
import { useNow } from '../hooks/useTime';
import { SegmentedControl } from './ui/Tabs';

const SEVERITY_VARS = { LOW: '--ns-sev-low', MEDIUM: '--ns-warn', HIGH: '--ns-high', CRITICAL: '--ns-crit' };
const CHART_HEIGHT = 120;
const BAR_GAP = 2;
const BAR_W = 10;

/**
 * Threat timeline (upgraded from the original hand-rolled SVG chart).
 * Now fed with real alerts from the WebSocket store, stacked by severity.
 */
export default function ThreatTimeline({ alerts, defaultWindow = '1h' }) {
  const [windowKey, setWindowKey] = useState(defaultWindow);
  const [tooltip, setTooltip] = useState(null);
  const chartRef = useRef(null);
  const now = useNow(5000);
  const cfg = TIMELINE_WINDOWS[windowKey];

  const buckets = useMemo(() => bucketAlerts(alerts, { now, windowMs: cfg.windowMs, bucketMs: cfg.bucketMs }), [alerts, now, cfg]);
  const maxCount = Math.max(1, ...buckets.map((b) => b.total));
  const totalThreats = buckets.reduce((sum, b) => sum + b.total, 0);
  const width = buckets.length * (BAR_W + BAR_GAP);

  function onHover(bucket, evt) {
    const rect = chartRef.current?.getBoundingClientRect();
    if (!rect) return;
    setTooltip({ bucket, x: evt.clientX - rect.left, width: rect.width });
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-[12px] text-fg-3">
          <Activity size={13} aria-hidden="true" />
          <span>
            <span className="mono text-fg">{totalThreats}</span> alert{totalThreats === 1 ? '' : 's'} in the {cfg.label.toLowerCase()} (real-time feed, by detection time)
          </span>
        </div>
        <SegmentedControl
          label="Timeline window"
          value={windowKey}
          onChange={setWindowKey}
          options={Object.entries(TIMELINE_WINDOWS).map(([value, w]) => ({ value, label: value, title: w.label }))}
        />
      </div>

      <div className="relative flex gap-2" ref={chartRef}>
        <div className="mono flex w-7 flex-none flex-col items-end justify-between pb-5 text-[10px] text-fg-3" aria-hidden="true">
          <span>{maxCount}</span>
          <span>{Math.ceil(maxCount / 2)}</span>
          <span>0</span>
        </div>
        <div className="min-w-0 flex-1">
          <svg
            width="100%"
            height={CHART_HEIGHT}
            viewBox={`0 0 ${width} ${CHART_HEIGHT}`}
            preserveAspectRatio="none"
            role="img"
            aria-label={`Threat timeline: ${totalThreats} alerts in the ${cfg.label.toLowerCase()}`}
          >
            <line x1="0" y1={CHART_HEIGHT * 0.5} x2={width} y2={CHART_HEIGHT * 0.5} style={{ stroke: 'var(--ns-border)' }} strokeWidth="0.6" strokeDasharray="4 4" />
            <line x1="0" y1="1" x2={width} y2="1" style={{ stroke: 'var(--ns-border)' }} strokeWidth="0.6" strokeDasharray="4 4" />
            <line x1="0" y1={CHART_HEIGHT - 0.5} x2={width} y2={CHART_HEIGHT - 0.5} style={{ stroke: 'var(--ns-border-strong)' }} strokeWidth="1" />
            {buckets.map((bucket, i) => {
              const x = i * (BAR_W + BAR_GAP);
              let y = CHART_HEIGHT;
              return (
                <g
                  key={bucket.start}
                  onMouseEnter={(e) => onHover(bucket, e.nativeEvent)}
                  onMouseMove={(e) => onHover(bucket, e.nativeEvent)}
                  onMouseLeave={() => setTooltip(null)}
                  style={{ cursor: bucket.total ? 'crosshair' : 'default' }}
                >
                  <rect x={x} y={0} width={BAR_W} height={CHART_HEIGHT} fill="transparent" />
                  {SEVERITIES.map((sev) => {
                    if (!bucket[sev]) return null;
                    const h = (bucket[sev] / maxCount) * (CHART_HEIGHT - 6);
                    y -= h;
                    return <rect key={sev} x={x} y={y} width={BAR_W} height={h} rx={1} style={{ fill: `var(${SEVERITY_VARS[sev]})` }} opacity={0.9} />;
                  })}
                </g>
              );
            })}
          </svg>
          <div className="mono flex justify-between pt-1 text-[10px] text-fg-3">
            <span>{formatChartTime(buckets[0].start, { withSeconds: windowKey === '10m' })}</span>
            <span>{formatChartTime(buckets[Math.floor(buckets.length / 2)].start, { withSeconds: windowKey === '10m' })}</span>
            <span>now</span>
          </div>
        </div>

        {tooltip && tooltip.bucket.total > 0 && (
          <div
            className="pointer-events-none absolute z-10 rounded-lg border border-line-strong bg-elevated px-3 py-2 text-[11px] shadow-xl"
            style={{ left: Math.max(0, Math.min(tooltip.x, (tooltip.width || 400) - 190)), bottom: CHART_HEIGHT + 4 }}
          >
            <div className="mono text-fg-2">
              {formatTime(tooltip.bucket.start)} – {formatTime(tooltip.bucket.end)}
            </div>
            {SEVERITIES.filter((s) => tooltip.bucket[s] > 0).map((s) => (
              <div key={s} className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-sm" style={{ background: `var(${SEVERITY_VARS[s]})` }} aria-hidden="true" />
                <span className="text-fg-2">{s}</span>
                <span className="mono ml-auto text-fg">{tooltip.bucket[s]}</span>
              </div>
            ))}
            {tooltip.bucket.ips.length > 0 && <div className="mono mt-1 text-fg-3">src: {tooltip.bucket.ips.join(', ')}</div>}
          </div>
        )}
      </div>
      <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-fg-3">
        {SEVERITIES.map((s) => (
          <span key={s} className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-sm" style={{ background: `var(${SEVERITY_VARS[s]})` }} aria-hidden="true" />
            {s}
          </span>
        ))}
      </div>
    </div>
  );
}
