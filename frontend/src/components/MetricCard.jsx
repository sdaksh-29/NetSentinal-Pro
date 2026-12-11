import { Skeleton } from './ui/Card';

/**
 * Compact metric card. `value` is pre-formatted text (or "—" when unknown —
 * never a made-up number). `tone` is a CSS variable name for the accent.
 */
export default function MetricCard({ label, value, sub, icon: Icon, tone = '--ns-accent', loading = false, title, emphasize = false, className = '' }) {
  return (
    <div className={`card flex min-w-0 flex-col gap-2 px-4 py-3.5 ${className}`} title={title}>
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[12px] font-medium text-fg-3">{label}</span>
        {Icon && (
          <span
            className="grid h-7 w-7 flex-none place-items-center rounded-lg"
            style={{ background: `color-mix(in oklab, var(${tone}) 14%, transparent)`, color: `var(${tone})` }}
            aria-hidden="true"
          >
            <Icon size={14} />
          </span>
        )}
      </div>
      {loading ? (
        <Skeleton className="h-7 w-24" />
      ) : (
        <span className="mono truncate text-[22px] leading-none font-semibold text-fg" style={emphasize ? { color: `var(${tone})` } : undefined}>
          {value}
        </span>
      )}
      {sub && <span className="truncate text-[11px] text-fg-3">{sub}</span>}
    </div>
  );
}
