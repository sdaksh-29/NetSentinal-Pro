import { useId } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { formatNumber } from '../../lib/format';

/** Accessible on/off switch. */
export function Toggle({ checked, onChange, label, description, disabled = false, id: idProp, size = 'md' }) {
  const autoId = useId();
  const id = idProp || autoId;
  const w = size === 'sm' ? 'w-8 h-[18px]' : 'w-9 h-5';
  const knob = size === 'sm' ? 'h-3.5 w-3.5' : 'h-4 w-4';
  const shift = size === 'sm' ? 'translate-x-[14px]' : 'translate-x-4';
  return (
    <div className="flex items-start gap-3">
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={Boolean(checked)}
        aria-label={label ? undefined : 'Toggle'}
        aria-labelledby={label ? `${id}-label` : undefined}
        aria-describedby={description ? `${id}-desc` : undefined}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 inline-flex flex-none items-center rounded-full border transition-colors ${w} ${
          checked ? 'border-accent bg-accent' : 'border-line-strong bg-elevated'
        } disabled:opacity-50`}
      >
        <span className={`inline-block transform rounded-full bg-white shadow transition-transform ${knob} ${checked ? shift : 'translate-x-0.5'}`} />
      </button>
      {(label || description) && (
        <div className="min-w-0">
          {label && (
            <label id={`${id}-label`} htmlFor={id} className="block cursor-pointer text-[13px] font-medium text-fg">
              {label}
            </label>
          )}
          {description && (
            <p id={`${id}-desc`} className="text-[12px] text-fg-3">
              {description}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

/** Label + control + help text + error, wired with aria attributes via render prop. */
export function Field({ label, help, error, children, className = '', required = false }) {
  const id = useId();
  const describedBy = [help ? `${id}-help` : null, error ? `${id}-err` : null].filter(Boolean).join(' ') || undefined;
  return (
    <div className={className}>
      {label && (
        <label htmlFor={id} className="label">
          {label}
          {required && <span className="ml-0.5 text-crit">*</span>}
        </label>
      )}
      {children({ id, 'aria-describedby': describedBy, 'aria-invalid': error ? 'true' : undefined })}
      {help && !error && (
        <p id={`${id}-help`} className="help">
          {help}
        </p>
      )}
      {error && (
        <p id={`${id}-err`} className="field-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

/** Server-side pagination footer. */
export function Pagination({ page, pageSize, total, totalPages, onPage, onPageSize, pageSizes = [10, 25, 50, 100] }) {
  const pages = totalPages || Math.max(1, Math.ceil((total || 0) / (pageSize || 25)));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total || 0, page * pageSize);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-[12px] text-fg-3">
      <span>
        {total > 0 ? (
          <>
            Showing <span className="mono text-fg-2">{formatNumber(from)}</span>–<span className="mono text-fg-2">{formatNumber(to)}</span> of{' '}
            <span className="mono text-fg-2">{formatNumber(total)}</span>
          </>
        ) : (
          'No results'
        )}
      </span>
      <div className="flex items-center gap-2">
        {onPageSize && (
          <label className="flex items-center gap-2">
            <span>Rows</span>
            <select className="select h-7 w-[70px] text-[12px]" value={pageSize} onChange={(e) => onPageSize(Number(e.target.value))} aria-label="Rows per page">
              {pageSizes.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
        )}
        <button type="button" className="btn btn-ghost btn-icon btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">
          <ChevronLeft size={14} aria-hidden="true" />
        </button>
        <span className="mono text-fg-2">
          {page} / {pages}
        </span>
        <button type="button" className="btn btn-ghost btn-icon btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page">
          <ChevronRight size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
