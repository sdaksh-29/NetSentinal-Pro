import { FlaskConical } from 'lucide-react';

/** Mandatory banner on every view that shows simulation data. */
export function SimulationBanner({ className = '', children }) {
  return (
    <div
      role="note"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1 rounded-[var(--ns-radius)] border px-4 py-2.5 text-[12px] ${className}`}
      style={{
        borderColor: 'color-mix(in oklab, var(--ns-sim) 40%, transparent)',
        background: 'color-mix(in oklab, var(--ns-sim) 9%, transparent)',
      }}
    >
      <FlaskConical size={15} style={{ color: 'var(--ns-sim)' }} aria-hidden="true" />
      <span className="text-fg-2">
        <strong className="font-semibold tracking-wide" style={{ color: 'var(--ns-sim)' }}>
          SIMULATION MODE
        </strong>{' '}
        — synthetic events, not real network traffic.
      </span>
      {children}
    </div>
  );
}

/** Small page section header (page title itself lives in the top bar). */
export function PageHeader({ description, actions, children }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0">
        {description && <p className="text-[13px] text-fg-2">{description}</p>}
        {children}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
