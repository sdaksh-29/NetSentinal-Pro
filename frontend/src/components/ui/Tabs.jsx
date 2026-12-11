import { useId, useRef } from 'react';

/** Accessible tab list. `tabs` = [{ id, label, icon?, badge? }]. */
export function Tabs({ tabs, value, onChange, className = '', size = 'md' }) {
  const refs = useRef({});
  function onKeyDown(e, index) {
    let next = null;
    if (e.key === 'ArrowRight') next = (index + 1) % tabs.length;
    if (e.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
    if (e.key === 'Home') next = 0;
    if (e.key === 'End') next = tabs.length - 1;
    if (next != null) {
      e.preventDefault();
      onChange(tabs[next].id);
      refs.current[tabs[next].id]?.focus();
    }
  }
  return (
    <div role="tablist" className={`flex flex-wrap items-center gap-1 border-b border-line ${className}`}>
      {tabs.map((t, i) => {
        const active = t.id === value;
        const Icon = t.icon;
        return (
          <button
            key={t.id}
            ref={(el) => {
              refs.current[t.id] = el;
            }}
            type="button"
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={active}
            aria-controls={`panel-${t.id}`}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(t.id)}
            onKeyDown={(e) => onKeyDown(e, i)}
            className={`-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 ${size === 'sm' ? 'py-2 text-[12px]' : 'py-2.5 text-[13px]'} font-medium transition-colors ${
              active ? 'border-accent text-fg' : 'border-transparent text-fg-3 hover:text-fg-2'
            }`}
          >
            {Icon && <Icon size={14} aria-hidden="true" />}
            {t.label}
            {t.badge != null && <span className="rounded bg-elevated px-1.5 text-[10px] text-fg-2">{t.badge}</span>}
          </button>
        );
      })}
    </div>
  );
}

/** Segmented control (single choice). options = [{ value, label, title? }] or strings. */
export function SegmentedControl({ options, value, onChange, label, size = 'sm', className = '', disabled = false }) {
  const groupId = useId();
  const opts = options.map((o) => (typeof o === 'string' ? { value: o, label: o } : o));
  return (
    <div
      role="radiogroup"
      aria-label={label}
      id={groupId}
      className={`inline-flex items-center rounded-lg border border-line-strong bg-panel p-0.5 ${className}`}
    >
      {opts.map((o) => {
        const active = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={active}
            title={o.title}
            disabled={disabled || o.disabled}
            onClick={() => onChange(o.value)}
            className={`rounded-md font-medium transition-colors ${size === 'sm' ? 'h-6 px-2.5 text-[11px]' : 'h-7 px-3 text-[12px]'} ${
              active ? 'bg-elevated text-fg shadow-sm ring-1 ring-line-strong' : 'text-fg-3 hover:text-fg-2'
            } disabled:opacity-50`}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
