import { Activity, Database, HeartPulse, Radio, RefreshCw, Server, Timer } from 'lucide-react';
import { deriveCaptureHealth, deriveDatabaseHealth } from '../lib/systemStatus';
import { formatRelative, formatUptime } from '../lib/format';
import { useUptime } from '../hooks/useUptime';
import { useNow } from '../hooks/useTime';
import { refreshHealth, useHealth } from '../store/healthStore';
import { useConnection, useMonitoringStatus, useWs, wsManager } from '../store/wsStore';
import { Card, CardHeader } from './ui/Card';

const LEVEL_VAR = { ok: '--ns-ok', idle: '--ns-accent', degraded: '--ns-warn', down: '--ns-crit', unknown: '--ns-neutral' };

function HealthRow({ icon: Icon, label, level, value, detail, action }) {
  const cssVar = LEVEL_VAR[level] || '--ns-neutral';
  return (
    <li className="flex items-center gap-3 px-4 py-2.5">
      <Icon size={15} className="flex-none text-fg-3" aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p className="text-[12px] font-medium text-fg">{label}</p>
        {detail && <p className="truncate text-[11px] text-fg-3" title={detail}>{detail}</p>}
      </div>
      {action}
      <span className="inline-flex flex-none items-center gap-1.5 text-[12px] font-medium" style={{ color: `color-mix(in oklab, var(${cssVar}) 85%, white)` }}>
        <span className="h-2 w-2 rounded-full" style={{ background: `var(${cssVar})` }} aria-hidden="true" />
        {value}
      </span>
    </li>
  );
}

/**
 * System Health: Backend (REST /api/health every 10 s), WebSocket (store state),
 * Packet capture, Database and backend Uptime. Disconnected services are never green.
 */
export default function SystemHealthPanel({ className = '' }) {
  const health = useHealth();
  const connection = useConnection();
  const status = useMonitoringStatus();
  const retryAt = useWs((s) => s.nextRetryAt);
  const now = useNow(1000);
  const uptime = useUptime(health.data ? health.data.uptime_seconds : null, health.receivedAt, health.status === 'ok');

  const backendLevel = health.status === 'ok' ? (health.data && health.data.status === 'degraded' ? 'degraded' : 'ok') : health.status === 'error' ? 'down' : 'unknown';
  const backendValue = health.status === 'ok' ? (backendLevel === 'degraded' ? 'Degraded' : 'Online') : health.status === 'error' ? 'Offline' : 'Checking…';
  const backendDetail =
    health.status === 'error'
      ? health.error?.message
      : health.checkedAt
        ? `v${health.data?.version ?? '?'} · checked ${formatRelative(health.checkedAt, now)}`
        : 'Waiting for first check';

  const wsLevel = connection === 'connected' ? 'ok' : connection === 'connecting' ? 'degraded' : 'down';
  const wsValue = connection === 'connected' ? 'Connected' : connection === 'connecting' ? 'Connecting' : 'Disconnected';
  const wsDetail =
    connection === 'disconnected' && retryAt ? `Retrying in ${Math.max(0, Math.ceil((retryAt - now) / 1000))} s` : connection === 'connected' ? 'Real-time events streaming' : 'Opening real-time channel';

  const cap = deriveCaptureHealth(health, connection === 'connected' ? status : null);
  const db = deriveDatabaseHealth(health);

  return (
    <Card className={className}>
      <CardHeader
        title="System health"
        icon={HeartPulse}
        actions={
          <button type="button" className="btn btn-ghost btn-icon btn-sm" onClick={() => refreshHealth()} aria-label="Re-check backend health" title="Re-check now">
            <RefreshCw size={13} aria-hidden="true" />
          </button>
        }
      />
      <ul className="divide-y divide-line/70">
        <HealthRow icon={Server} label="Backend API" level={backendLevel} value={backendValue} detail={backendDetail} />
        <HealthRow
          icon={Radio}
          label="WebSocket"
          level={wsLevel}
          value={wsValue}
          detail={wsDetail}
          action={
            connection === 'disconnected' ? (
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => wsManager.reconnectNow()}>
                Retry now
              </button>
            ) : null
          }
        />
        <HealthRow icon={Activity} label="Packet capture" level={cap.level} value={cap.label} detail={cap.detail} />
        <HealthRow icon={Database} label="Database" level={db.level} value={db.label} detail={db.detail} />
        <HealthRow
          icon={Timer}
          label="Backend uptime"
          level={health.status === 'ok' ? 'ok' : 'unknown'}
          value={<span className="mono">{uptime == null ? '—' : formatUptime(uptime)}</span>}
          detail={health.data?.started_at ? `Started ${formatRelative(health.data.started_at, now)}` : 'Unknown'}
        />
      </ul>
    </Card>
  );
}
