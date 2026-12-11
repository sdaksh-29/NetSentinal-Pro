import { useNavigate } from 'react-router-dom';
import { ArrowRight, ShieldCheck } from 'lucide-react';
import { THREAT_TYPE_LABELS } from '../lib/constants';
import { alertSource, alertTarget, formatDateTime, formatRelative } from '../lib/format';
import { useNow } from '../hooks/useTime';
import { ModeBadge, SeverityBadge } from './ui/Badge';
import { EmptyState } from './ui/EmptyState';

/**
 * Real-time threat feed (newest first). New entries slide in; each row opens
 * the alert in Threat History.
 */
export default function ThreatFeed({ alerts, limit = 10, emptyTitle = 'No alerts yet', emptyMessage, showMode = true, dense = false }) {
  const navigate = useNavigate();
  const now = useNow(5000);
  const rows = alerts.slice(0, limit);

  if (rows.length === 0) {
    return (
      <EmptyState
        icon={ShieldCheck}
        compact
        title={emptyTitle}
        message={emptyMessage || 'Alerts appear here in real time when a detection rule fires during Live Monitoring or a simulation.'}
      />
    );
  }

  return (
    <ul className="divide-y divide-line/70">
      {rows.map((a) => (
        <li key={a.id} className="entry-in">
          <button
            type="button"
            onClick={() => navigate(`/threats/history?alert=${encodeURIComponent(a.id)}`)}
            className={`group flex w-full items-center gap-3 px-4 text-left transition-colors hover:bg-hover ${dense ? 'py-2' : 'py-2.5'}`}
          >
            <span className="w-[104px] flex-none">
              <SeverityBadge severity={a.severity} score={a.risk_score} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex items-center gap-2">
                <span className="truncate text-[13px] font-medium text-fg">{THREAT_TYPE_LABELS[a.threat_type] || a.threat_type}</span>
                {a.occurrences > 1 && <span className="mono text-[11px] text-fg-3">×{a.occurrences}</span>}
                {a.status !== 'OPEN' && <span className="text-[10px] font-semibold tracking-wide text-fg-3 uppercase">{a.status}</span>}
              </span>
              <span className="mono block truncate text-[11px] text-fg-3">
                {alertSource(a)} <span className="text-fg-3">→</span> {alertTarget(a)}
              </span>
            </span>
            {showMode && (
              <span className="flex-none">
                <ModeBadge mode={a.mode} short />
              </span>
            )}
            <span className="mono w-[64px] flex-none text-right text-[11px] text-fg-3" title={formatDateTime(a.detected_at)}>
              {formatRelative(a.detected_at, now)}
            </span>
            <ArrowRight size={13} className="flex-none text-fg-3 opacity-0 transition-opacity group-hover:opacity-100" aria-hidden="true" />
          </button>
        </li>
      ))}
    </ul>
  );
}
