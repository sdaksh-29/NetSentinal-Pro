import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Bell, CheckCheck, ShieldCheck } from 'lucide-react';
import { THREAT_TYPE_LABELS } from '../../lib/constants';
import { formatAlertRoute, formatRelative, toMillis } from '../../lib/format';
import { markAllRead, useUnread } from '../../store/notificationsStore';
import { ModeBadge, SeverityBadge } from '../ui/Badge';

/** Bell with unread count and a dropdown of the most recent alerts. */
export function NotificationsMenu() {
  const { alerts, unread, readAt } = useUnread();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (!open) return undefined;
    function onDoc(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false);
    }
    function onKey(e) {
      if (e.key === 'Escape') setOpen(false);
    }
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const recent = alerts.slice(0, 8);

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        className="btn btn-ghost btn-icon relative"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="true"
        aria-expanded={open}
        aria-label={unread > 0 ? `Notifications, ${unread} unread alerts` : 'Notifications'}
      >
        <Bell size={16} aria-hidden="true" />
        {unread > 0 && (
          <span className="mono absolute -top-0.5 -right-0.5 grid h-4 min-w-4 place-items-center rounded-full bg-crit px-1 text-[9px] font-bold text-white">
            {unread > 99 ? '99+' : unread}
          </span>
        )}
      </button>
      {open && (
        <div className="fade-in absolute top-11 right-0 z-50 w-[380px] overflow-hidden rounded-[var(--ns-radius)] border border-line-strong bg-card shadow-2xl" role="menu">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <div>
              <p className="text-[13px] font-semibold text-fg">Recent alerts</p>
              <p className="text-[11px] text-fg-3">{unread > 0 ? `${unread} unread` : 'All caught up'}</p>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => markAllRead(alerts)} disabled={unread === 0}>
              <CheckCheck size={13} aria-hidden="true" /> Mark all read
            </button>
          </div>
          <ul className="max-h-[360px] overflow-y-auto">
            {recent.length === 0 && (
              <li className="flex flex-col items-center gap-2 px-4 py-8 text-center text-[12px] text-fg-3">
                <ShieldCheck size={18} aria-hidden="true" />
                No alerts received in this session.
              </li>
            )}
            {recent.map((a) => {
              const isUnread = toMillis(a.detected_at) > readAt;
              return (
                <li key={a.id}>
                  <button
                    type="button"
                    role="menuitem"
                    className="flex w-full gap-3 border-b border-line/60 px-4 py-2.5 text-left transition-colors hover:bg-hover"
                    onClick={() => {
                      setOpen(false);
                      navigate(`/threats/history?alert=${encodeURIComponent(a.id)}`);
                    }}
                  >
                    <span className={`mt-1.5 h-1.5 w-1.5 flex-none rounded-full ${isUnread ? 'bg-accent' : 'bg-transparent'}`} aria-hidden="true" />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-2">
                        <SeverityBadge severity={a.severity} />
                        <ModeBadge mode={a.mode} short />
                        <span className="ml-auto text-[11px] text-fg-3">{formatRelative(a.detected_at)}</span>
                      </span>
                      <span className="mt-1 block truncate text-[12px] font-medium text-fg">{a.title || THREAT_TYPE_LABELS[a.threat_type]}</span>
                      <span className="mono block truncate text-[11px] text-fg-3">
                        {formatAlertRoute(a)}
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          <div className="px-4 py-2.5 text-right">
            <Link to="/threats/history" className="text-[12px] font-medium text-accent hover:underline" onClick={() => setOpen(false)}>
              View all in Threat History →
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
