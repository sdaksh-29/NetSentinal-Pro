import { AlertOctagon, CheckCircle2, Info, ShieldAlert, TriangleAlert, X } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { dismissToast, useToasts } from '../../store/toastStore';
import { ModeBadge } from './Badge';
import { severityVar } from './tones';

const KIND = {
  success: { icon: CheckCircle2, cssVar: '--ns-ok' },
  error: { icon: AlertOctagon, cssVar: '--ns-crit' },
  warning: { icon: TriangleAlert, cssVar: '--ns-warn' },
  info: { icon: Info, cssVar: '--ns-accent' },
};

export function Toaster() {
  const toasts = useToasts();
  const navigate = useNavigate();
  return (
    <div
      className="pointer-events-none fixed bottom-4 z-[80] flex w-[360px] max-w-[calc(100vw-2rem)] flex-col gap-2 transition-[right] duration-200"
      style={{ right: 'min(calc(var(--ns-drawer-offset, 0px) + 1rem), calc(100vw - 376px))' }}
    >
      {/* Polite region for routine toasts; alerts and errors are announced assertively. */}
      <div aria-live="polite" className="sr-only">
        {toasts
          .filter((t) => t.kind === 'success' || t.kind === 'info')
          .map((t) => `${t.title}. ${t.message || ''}`)
          .join(' ')}
      </div>
      {toasts.map((t) => {
        const isAlert = t.kind === 'alert';
        const meta = isAlert ? { icon: ShieldAlert, cssVar: severityVar(t.severity) } : KIND[t.kind] || KIND.info;
        const Icon = meta.icon;
        return (
          <div
            key={t.id}
            role={t.kind === 'error' || isAlert ? 'alert' : 'status'}
            className="entry-in pointer-events-auto flex gap-3 rounded-[var(--ns-radius)] border border-line-strong bg-elevated p-3 shadow-2xl"
            style={{ borderLeft: `3px solid var(${meta.cssVar})` }}
          >
            <Icon size={16} className="mt-0.5 flex-none" style={{ color: `var(${meta.cssVar})` }} aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <p className="truncate text-[13px] font-semibold text-fg">{t.title}</p>
                {isAlert && t.mode && <ModeBadge mode={t.mode} short />}
              </div>
              {t.message && <p className="mt-0.5 text-[12px] break-words text-fg-2">{t.message}</p>}
              {t.action && (
                <button
                  type="button"
                  className="mt-1.5 text-[12px] font-medium text-accent hover:underline"
                  onClick={() => {
                    if (t.action.onClick) t.action.onClick();
                    if (t.action.to) navigate(t.action.to);
                    dismissToast(t.id);
                  }}
                >
                  {t.action.label}
                </button>
              )}
            </div>
            <button type="button" className="btn btn-ghost btn-icon btn-sm -mt-1 -mr-1" onClick={() => dismissToast(t.id)} aria-label="Dismiss notification">
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
