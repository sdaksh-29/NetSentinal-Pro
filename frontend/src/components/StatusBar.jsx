import { Link, useLocation } from 'react-router-dom';
import { CircleDot, FlaskConical, Menu, Settings } from 'lucide-react';
import { titleForPath } from '../lib/nav';
import { deriveMonitoringMode, deriveSystemStatus } from '../lib/systemStatus';
import { formatDate, formatTime, initials } from '../lib/format';
import { useNow } from '../hooks/useTime';
import { useHealth } from '../store/healthStore';
import { useUi } from '../store/settingsStore';
import { useConnection, useMonitoringStatus } from '../store/wsStore';
import { NotificationsMenu } from './layout/NotificationsMenu';

const LEVEL_VAR = {
  ok: '--ns-ok',
  degraded: '--ns-warn',
  down: '--ns-crit',
  unknown: '--ns-neutral',
};

function Pill({ cssVar, children, title, pulse = false }) {
  return (
    <span
      className="inline-flex h-7 items-center gap-2 rounded-full border px-3 text-[12px] font-medium whitespace-nowrap"
      style={{
        color: `color-mix(in oklab, var(${cssVar}) 80%, white)`,
        background: `color-mix(in oklab, var(${cssVar}) 12%, transparent)`,
        borderColor: `color-mix(in oklab, var(${cssVar}) 35%, transparent)`,
      }}
      title={title}
    >
      {pulse ? (
        <span className="live-dot" aria-hidden="true" />
      ) : (
        <span className="h-1.5 w-1.5 rounded-full" style={{ background: `var(${cssVar})` }} aria-hidden="true" />
      )}
      {children}
    </span>
  );
}

/** Persistent IDLE / LIVE / SIMULATION badge (LIVE only when status.live.active is true). */
export function MonitoringModeBadge() {
  const status = useMonitoringStatus();
  const connection = useConnection();
  const m = deriveMonitoringMode(status, connection);
  if (m.mode === 'LIVE') {
    return (
      <Link to="/network" aria-label={`Monitoring mode LIVE. ${m.detail}`} className="rounded-full">
        <Pill cssVar="--ns-crit" pulse title={m.detail}>
          LIVE <span className="hidden font-normal opacity-90 xl:inline">· {m.detail}</span>
        </Pill>
      </Link>
    );
  }
  if (m.mode === 'SIMULATION') {
    return (
      <Link to="/simulation" aria-label={`Monitoring mode SIMULATION. ${m.detail}`} className="rounded-full">
        <Pill cssVar="--ns-sim" title={m.detail}>
          <FlaskConical size={12} aria-hidden="true" /> SIMULATION
        </Pill>
      </Link>
    );
  }
  return (
    <Pill cssVar="--ns-neutral" title={m.detail}>
      {m.mode === 'IDLE' ? 'IDLE' : 'MODE UNKNOWN'}
    </Pill>
  );
}

/**
 * Top bar (upgraded from the original StatusBar): page title, system status,
 * monitoring mode, live clock, notifications, settings and operator identity.
 */
export default function StatusBar({ onMenu, showMenuButton = false }) {
  const location = useLocation();
  const health = useHealth();
  const connection = useConnection();
  const ui = useUi();
  const now = useNow(1000);
  const sys = deriveSystemStatus(health, connection);

  return (
    <header className="flex h-[var(--ns-topbar-h)] flex-none items-center justify-between gap-4 border-b border-line bg-panel px-5">
      <div className="flex min-w-0 items-center gap-3">
        {showMenuButton && (
          <button type="button" className="btn btn-ghost btn-icon" onClick={onMenu} aria-label="Open navigation">
            <Menu size={16} aria-hidden="true" />
          </button>
        )}
        <h1 className="truncate text-[18px] font-semibold tracking-tight text-fg">{titleForPath(location.pathname)}</h1>
      </div>

      <div className="flex flex-none items-center gap-2.5">
        <Pill cssVar={LEVEL_VAR[sys.level]} title={sys.reasons.length ? sys.reasons.join(' · ') : 'Backend healthy, real-time channel connected'}>
          <span aria-label={`System status: ${sys.label}`}>{sys.label}</span>
        </Pill>
        <MonitoringModeBadge />
        <div className="hidden h-7 items-center gap-2 border-l border-line pl-3 lg:flex" aria-label="Current date and time">
          <CircleDot size={12} className="text-fg-3" aria-hidden="true" />
          <span className="mono text-[12px] text-fg-2">
            {formatDate(now)} <span className="text-fg">{formatTime(now)}</span>
          </span>
        </div>
        <div className="flex items-center gap-1 border-l border-line pl-2">
          <NotificationsMenu />
          <Link to="/settings" className="btn btn-ghost btn-icon" aria-label="Settings" title="Settings">
            <Settings size={16} aria-hidden="true" />
          </Link>
        </div>
        <Link
          to="/settings?tab=appearance"
          className="flex items-center gap-2 rounded-lg border border-line bg-elevated py-1 pr-3 pl-1 transition-colors hover:border-line-strong"
          title="Operator (change in Settings → Appearance)"
          aria-label={`Operator ${ui.operator_name || 'Operator'} — open appearance settings`}
        >
          <span className="grid h-6 w-6 place-items-center rounded-md bg-accent/20 text-[11px] font-bold text-accent" aria-hidden="true">
            {initials(ui.operator_name)}
          </span>
          <span className="hidden max-w-[120px] truncate text-[12px] font-medium text-fg-2 md:inline">{ui.operator_name || 'Operator'}</span>
        </Link>
      </div>
    </header>
  );
}
