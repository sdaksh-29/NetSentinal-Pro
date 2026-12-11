import {
  DEVICE_STATUS_LABELS,
  DEVICE_TYPE_LABELS,
  THREAT_TYPE_LABELS,
} from '../../lib/constants';
import { severityVar, statusVar, tone } from './tones';

const ALERT_STATUS_VARS = { OPEN: '--ns-accent', ACKNOWLEDGED: '--ns-warn', RESOLVED: '--ns-ok' };
const SESSION_STATUS_VARS = { RUNNING: '--ns-accent-2', COMPLETED: '--ns-ok', STOPPED: '--ns-neutral', FAILED: '--ns-crit' };
const PROTOCOL_VARS = { TCP: '--ns-accent', UDP: '--ns-accent-2', ICMP: '--ns-high', DNS: '--ns-sim', OTHER: '--ns-neutral' };

export function Badge({ cssVar = '--ns-neutral', dot = false, children, className = '', title, ...rest }) {
  return (
    <span className={`badge ${className}`} style={tone(cssVar)} title={title} {...rest}>
      {dot && <span className="badge-dot" aria-hidden="true" />}
      {children}
    </span>
  );
}

export function SeverityBadge({ severity, score }) {
  if (!severity) return <span className="text-fg-3">—</span>;
  return (
    <Badge cssVar={severityVar(severity)} title={`Severity ${severity}${score != null ? `, risk score ${score}` : ''}`}>
      {severity}
      {score != null && <span className="mono font-medium opacity-80">{score}</span>}
    </Badge>
  );
}

/**
 * LIVE vs SIMULATION — always visually distinct (red dot vs violet "SIM").
 * `idle` marks a data-mode label for a mode that is not running right now
 * (neutral styling, so "LIVE" never looks like an active capture).
 */
export function ModeBadge({ mode, short = false, idle = false }) {
  if (idle && (mode === 'LIVE' || mode === 'SIMULATION')) {
    return (
      <Badge cssVar="--ns-neutral" title={mode === 'LIVE' ? 'Live capture data — capture is not running now' : 'Simulation data — no simulation is running now'}>
        {mode === 'LIVE' ? 'LIVE DATA' : short ? 'SIM' : 'SIMULATION'} · {mode === 'LIVE' ? 'not capturing' : 'stopped'}
      </Badge>
    );
  }
  if (mode === 'LIVE') {
    return (
      <Badge cssVar="--ns-crit" dot title="Real passive capture">
        LIVE
      </Badge>
    );
  }
  if (mode === 'SIMULATION') {
    return (
      <Badge cssVar="--ns-sim" title="Synthetic events from the Simulation Lab">
        {short ? 'SIM' : 'SIMULATION'}
      </Badge>
    );
  }
  return <Badge cssVar="--ns-neutral">{mode || '—'}</Badge>;
}

export function AlertStatusBadge({ status }) {
  return <Badge cssVar={ALERT_STATUS_VARS[status] || '--ns-neutral'}>{status || '—'}</Badge>;
}

export function DeviceStatusBadge({ status }) {
  return (
    <Badge cssVar={statusVar(status)} dot>
      {DEVICE_STATUS_LABELS[status] || status || '—'}
    </Badge>
  );
}

export function SessionStatusBadge({ status }) {
  return (
    <Badge cssVar={SESSION_STATUS_VARS[status] || '--ns-neutral'} dot={status === 'RUNNING'}>
      {status || '—'}
    </Badge>
  );
}

export function ProtocolBadge({ protocol }) {
  return <Badge cssVar={PROTOCOL_VARS[protocol] || '--ns-neutral'}>{protocol || '—'}</Badge>;
}

export function ThreatTypeBadge({ type }) {
  return <Badge cssVar="--ns-accent">{THREAT_TYPE_LABELS[type] || type || '—'}</Badge>;
}

export function DeviceTypeLabel({ type, basis }) {
  const label = DEVICE_TYPE_LABELS[type] || type || 'Unknown';
  return (
    <span
      className="inline-flex items-center gap-1 text-fg-2 underline decoration-dotted decoration-fg-3 underline-offset-4"
      data-tooltip={basis ? `Inferred: ${basis}` : 'No basis reported'}
      tabIndex={0}
    >
      {label}
    </span>
  );
}
