/** NetSentinel Pro mark: shield with radar sweep (inline SVG, no external assets). */
export function LogoMark({ size = 28, className = '' }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" className={className} aria-hidden="true">
      <path
        d="M16 2.5 27 6.6v8.2c0 7.1-4.6 12.6-11 14.7C9.6 27.4 5 21.9 5 14.8V6.6L16 2.5Z"
        style={{ fill: 'color-mix(in oklab, var(--ns-accent) 16%, transparent)', stroke: 'var(--ns-accent)' }}
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="15.5" r="6.2" style={{ stroke: 'var(--ns-accent-2)' }} strokeOpacity="0.55" strokeWidth="1.1" />
      <circle cx="16" cy="15.5" r="3" style={{ stroke: 'var(--ns-accent-2)' }} strokeOpacity="0.8" strokeWidth="1.1" />
      <path d="M16 15.5 20.8 11.6" style={{ stroke: 'var(--ns-accent-2)' }} strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="16" cy="15.5" r="1.4" style={{ fill: 'var(--ns-accent-2)' }} />
      <circle cx="20.3" cy="18.4" r="1.1" style={{ fill: 'var(--ns-crit)' }} />
    </svg>
  );
}

export function Logo({ collapsed = false }) {
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark size={28} />
      {!collapsed && (
        <div className="leading-tight">
          <div className="text-[14px] font-semibold tracking-tight text-fg">
            NetSentinel <span className="text-accent">Pro</span>
          </div>
          <div className="text-[10px] font-medium tracking-[0.12em] text-fg-3 uppercase">Intrusion detection</div>
        </div>
      )}
    </div>
  );
}
