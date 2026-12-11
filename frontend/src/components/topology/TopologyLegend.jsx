import { DEVICE_STATUS_LABELS } from '../../lib/constants';

const SHAPES = [
  { key: 'router', label: 'Router' },
  { key: 'gateway', label: 'Gateway' },
  { key: 'server', label: 'Server' },
  { key: 'client', label: 'Client' },
  { key: 'unknown', label: 'Unknown' },
  { key: 'external', label: 'External host' },
];

const STATUSES = [
  { key: 'normal', cssVar: '--ns-ok' },
  { key: 'suspicious', cssVar: '--ns-warn' },
  { key: 'high', cssVar: '--ns-high' },
  { key: 'critical', cssVar: '--ns-crit' },
  { key: 'inactive', cssVar: '--ns-neutral' },
];

function ShapeIcon({ kind }) {
  const stroke = 'var(--ns-text-2)';
  const fill = 'color-mix(in oklab, var(--ns-text-2) 25%, transparent)';
  const common = { width: 14, height: 14, viewBox: '0 0 16 16', 'aria-hidden': true };
  switch (kind) {
    case 'router':
      return (
        <svg {...common}>
          <path d="M8 1.5 14 8l-6 6.5L2 8Z" style={{ fill, stroke }} strokeWidth="1.2" />
        </svg>
      );
    case 'gateway':
      return (
        <svg {...common}>
          <path d="M5 2h6l3.5 6-3.5 6H5L1.5 8Z" style={{ fill, stroke }} strokeWidth="1.2" />
        </svg>
      );
    case 'server':
      return (
        <svg {...common}>
          <rect x="3" y="3" width="10" height="10" rx="1" style={{ fill, stroke }} strokeWidth="1.2" />
        </svg>
      );
    case 'client':
      return (
        <svg {...common}>
          <circle cx="8" cy="8" r="5.5" style={{ fill, stroke }} strokeWidth="1.2" />
        </svg>
      );
    case 'unknown':
      return (
        <svg {...common}>
          <path d="M8 1.8 13.5 5v6L8 14.2 2.5 11V5Z M8 1.8v12.4 M2.5 5l11 6 M13.5 5l-11 6" style={{ fill: 'none', stroke }} strokeWidth="1" />
        </svg>
      );
    case 'external':
      return (
        <svg {...common}>
          <circle cx="8" cy="8" r="6" style={{ fill: 'none', stroke: 'var(--ns-accent-2)' }} strokeWidth="1.2" strokeDasharray="2 2" />
          <circle cx="8" cy="8" r="2.5" style={{ fill, stroke }} strokeWidth="1" />
        </svg>
      );
    default:
      return null;
  }
}

/** Legend explaining shapes (device types), colours (status) and line meaning. */
export function TopologyLegend({ compact = false, layout = 'panel' }) {
  if (layout === 'row') {
    return (
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-[11px] text-fg-2" aria-label="Topology legend">
        <span className="section-label">Shape</span>
        {SHAPES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5">
            <ShapeIcon kind={s.key} />
            {s.label}
          </span>
        ))}
        <span className="section-label ml-2">Status</span>
        {STATUSES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: `var(${s.cssVar})` }} aria-hidden="true" />
            {DEVICE_STATUS_LABELS[s.key]}
          </span>
        ))}
        <span className="section-label ml-2">Links</span>
        <span className="flex items-center gap-1.5">
          <svg width="22" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="21" y2="4" style={{ stroke: 'var(--ns-accent)' }} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="13" cy="4" r="2.2" style={{ fill: 'var(--ns-accent)' }} />
          </svg>
          active traffic (pulse speed = activity)
        </span>
        <span className="flex items-center gap-1.5">
          <svg width="22" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="21" y2="4" style={{ stroke: 'var(--ns-crit)' }} strokeWidth="1.5" />
          </svg>
          alert-related (colour = severity)
        </span>
        <span className="flex items-center gap-1.5">
          <svg width="22" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="21" y2="4" style={{ stroke: 'var(--ns-neutral)' }} strokeOpacity="0.45" strokeWidth="1.5" />
          </svg>
          inactive
        </span>
        <span className="text-fg-3">Rings: centre router/gateway · inner servers · middle clients · outer external</span>
      </div>
    );
  }
  return (
    <div className={`rounded-[var(--ns-radius-sm)] border border-line-strong bg-panel/90 p-3 text-[11px] text-fg-2 shadow-xl backdrop-blur ${compact ? 'w-[200px]' : 'w-[236px]'}`}>
      <p className="section-label mb-1.5">Device type (shape)</p>
      <ul className="grid grid-cols-2 gap-x-2 gap-y-1">
        {SHAPES.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5">
            <ShapeIcon kind={s.key} />
            {s.label}
          </li>
        ))}
      </ul>
      <p className="section-label mt-2.5 mb-1.5">Status (colour)</p>
      <ul className="grid grid-cols-2 gap-x-2 gap-y-1">
        {STATUSES.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: `var(${s.cssVar})` }} aria-hidden="true" />
            {DEVICE_STATUS_LABELS[s.key]}
          </li>
        ))}
      </ul>
      <p className="section-label mt-2.5 mb-1.5">Connections</p>
      <ul className="space-y-1">
        <li className="flex items-center gap-2">
          <svg width="26" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="25" y2="4" style={{ stroke: 'var(--ns-accent)' }} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="16" cy="4" r="2.2" style={{ fill: 'var(--ns-accent)' }} />
          </svg>
          Active traffic (pulse = packets, faster = busier)
        </li>
        <li className="flex items-center gap-2">
          <svg width="26" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="25" y2="4" style={{ stroke: 'var(--ns-crit)' }} strokeWidth="1.5" />
          </svg>
          Alert-related (colour = severity)
        </li>
        <li className="flex items-center gap-2">
          <svg width="26" height="8" aria-hidden="true">
            <line x1="1" y1="4" x2="25" y2="4" style={{ stroke: 'var(--ns-neutral)' }} strokeOpacity="0.45" strokeWidth="1.5" />
          </svg>
          Inactive (no recent packets)
        </li>
      </ul>
      {!compact && <p className="mt-2.5 text-[10px] leading-snug text-fg-3">Rings: centre = router/gateway, inner = servers, middle = clients, outer = external hosts.</p>}
    </div>
  );
}
