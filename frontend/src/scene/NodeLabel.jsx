import { DEVICE_STATUS_LABELS, DEVICE_TYPE_LABELS } from '../lib/constants';
import { formatBytes, formatNumber } from '../lib/format';

const STATUS_TEXT = {
  critical: 'var(--ns-crit)',
  high: 'var(--ns-high)',
  suspicious: 'var(--ns-warn)',
};

/**
 * Floating label for a node (upgraded from the original drei <Html> label).
 * Rendered in a DOM overlay above the canvas and positioned every frame by the
 * scene's label projector via `labelRef` — no nested React roots, no per-frame
 * re-render, so dozens of labels stay cheap.
 */
export default function NodeLabel({ node, refCallback, emphasis = false }) {
  const threat = STATUS_TEXT[node.status];
  return (
    <div
      ref={refCallback}
      className="pointer-events-none absolute top-0 left-0 whitespace-nowrap select-none"
      style={{
        visibility: 'hidden',
        willChange: 'transform',
        fontFamily: 'var(--ns-font-mono)',
        fontSize: emphasis ? 12 : 11,
        lineHeight: 1.2,
        fontWeight: threat || emphasis ? 600 : 500,
        color: threat || (emphasis ? 'var(--ns-text)' : 'var(--ns-text-2)'),
        textShadow: '0 1px 2px rgba(0,0,0,0.95), 0 0 6px rgba(0,0,0,0.6)',
      }}
    >
      {node.label && node.label !== node.ip ? node.label : node.ip}
      {node.is_monitor_host && <span style={{ color: 'var(--ns-accent-2)' }}> ●</span>}
    </div>
  );
}

/** Hover tooltip with the key facts about a node (same projection mechanism). */
export function NodeTooltip({ node, refCallback }) {
  return (
    <div
      ref={refCallback}
      role="tooltip"
      className="pointer-events-none absolute top-0 left-0 z-10 rounded-lg border border-line-strong bg-elevated px-2.5 py-2 text-[12px] whitespace-nowrap shadow-2xl"
      style={{ visibility: 'hidden', willChange: 'transform', minWidth: 180 }}
    >
      <div className="mono font-semibold text-fg">{node.ip}</div>
      {node.label && node.label !== node.ip && <div className="text-fg-2">{node.label}</div>}
      <div className="mt-1 text-fg-3">
        {DEVICE_TYPE_LABELS[node.device_type] || 'Unknown'} · {node.is_internal === false ? 'external' : 'internal'}
        {node.is_monitor_host ? ' · this host' : ''}
      </div>
      <div className="mt-0.5" style={{ color: STATUS_TEXT[node.status] || 'var(--ns-text-2)' }}>
        {DEVICE_STATUS_LABELS[node.status] || node.status}
        {node.alert_count ? ` · ${node.alert_count} alert${node.alert_count === 1 ? '' : 's'}` : ''}
      </div>
      <div className="mono mt-0.5 text-fg-3">
        {formatNumber(node.packets)} pkts · {formatBytes(node.bytes)}
      </div>
      <div className="mt-1 text-[11px] text-fg-3">Click for details</div>
    </div>
  );
}
