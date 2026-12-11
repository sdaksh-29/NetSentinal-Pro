import { AlertTriangle, FlaskConical, Inbox, Radar, RefreshCw, WifiOff } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { EMPTY_STATE_HINT } from '../../lib/constants';

/**
 * Honest empty state. By default explains that there is no data yet and offers
 * the two ways to produce data: Live Monitoring or the Simulation Lab.
 */
export function EmptyState({
  icon: Icon = Inbox,
  title = 'No data yet',
  message = EMPTY_STATE_HINT,
  actions,
  showSourceActions = true,
  compact = false,
  className = '',
}) {
  const navigate = useNavigate();
  return (
    <div className={`flex flex-col items-center justify-center text-center ${compact ? 'gap-2 px-4 py-6' : 'gap-3 px-6 py-10'} ${className}`}>
      <span className="grid h-10 w-10 place-items-center rounded-xl border border-line bg-elevated text-fg-3">
        <Icon size={18} aria-hidden="true" />
      </span>
      <div>
        <p className="text-[13px] font-semibold text-fg">{title}</p>
        {message && <p className="mx-auto mt-1 max-w-md text-[12px] text-fg-3">{message}</p>}
      </div>
      {(actions || showSourceActions) && (
        <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
          {actions}
          {showSourceActions && (
            <>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => navigate('/network')}>
                <Radar size={13} aria-hidden="true" /> Start Live Monitoring
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => navigate('/simulation')}>
                <FlaskConical size={13} aria-hidden="true" /> Open Simulation Lab
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

/** Error state for failed API calls, with a retry button. */
export function ErrorState({ error, onRetry, title, compact = false, className = '' }) {
  const unreachable = error && error.isUnreachable;
  const Icon = unreachable ? WifiOff : AlertTriangle;
  return (
    <div role="alert" className={`flex flex-col items-center justify-center text-center ${compact ? 'gap-2 px-4 py-6' : 'gap-3 px-6 py-10'} ${className}`}>
      <span className="grid h-10 w-10 place-items-center rounded-xl border border-crit/40 bg-crit/10 text-crit">
        <Icon size={18} aria-hidden="true" />
      </span>
      <div>
        <p className="text-[13px] font-semibold text-fg">{title || (unreachable ? 'Backend unreachable' : 'Could not load data')}</p>
        <p className="mx-auto mt-1 max-w-md text-[12px] text-fg-3">{error ? error.message : 'Unknown error'}</p>
        {error && error.code && !unreachable && <p className="mono mt-1 text-[11px] text-fg-3">{error.code}</p>}
      </div>
      {onRetry && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry}>
          <RefreshCw size={13} aria-hidden="true" /> Retry
        </button>
      )}
    </div>
  );
}
