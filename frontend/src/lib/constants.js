/**
 * Shared enums, labels and colours (mirrors docs/API_REFERENCE.md).
 */

export const MODES = ['LIVE', 'SIMULATION'];
export const MODE_FILTERS = ['ALL', 'LIVE', 'SIMULATION'];

export const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
export const SEVERITY_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

export const ALERT_STATUSES = ['OPEN', 'ACKNOWLEDGED', 'RESOLVED'];

export const THREAT_TYPES = [
  'PORT_SCAN',
  'BRUTE_FORCE',
  'SUSPICIOUS_OUTBOUND',
  'SYN_FLOOD',
  'ICMP_ANOMALY',
  'DNS_ANOMALY',
];

export const THREAT_TYPE_LABELS = {
  PORT_SCAN: 'Port scan',
  BRUTE_FORCE: 'Brute-force pattern',
  SUSPICIOUS_OUTBOUND: 'Suspicious outbound',
  SYN_FLOOD: 'SYN flood',
  ICMP_ANOMALY: 'ICMP anomaly',
  DNS_ANOMALY: 'DNS anomaly',
};

export const THREAT_MODULES = {
  PORT_SCAN: { letter: 'A', name: 'Port scanning' },
  BRUTE_FORCE: { letter: 'B', name: 'Brute-force patterns' },
  SUSPICIOUS_OUTBOUND: { letter: 'C', name: 'Suspicious outbound / exfiltration indicators' },
  SYN_FLOOD: { letter: 'D', name: 'SYN flood indicators' },
  ICMP_ANOMALY: { letter: 'E', name: 'ICMP anomalies' },
  DNS_ANOMALY: { letter: 'F', name: 'DNS anomalies' },
};

export const DEVICE_TYPES = ['router', 'gateway', 'server', 'client', 'unknown'];
export const DEVICE_TYPE_LABELS = {
  router: 'Router',
  gateway: 'Gateway',
  server: 'Server',
  client: 'Client',
  unknown: 'Unknown',
};

export const DEVICE_STATUSES = ['normal', 'suspicious', 'high', 'critical', 'inactive'];
export const DEVICE_STATUS_LABELS = {
  normal: 'Normal',
  suspicious: 'Suspicious',
  high: 'High risk',
  critical: 'Critical',
  inactive: 'Inactive',
};

export const PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'DNS', 'OTHER'];

export const FILTER_PRESETS = [
  { value: 'all', label: 'All traffic (recommended)', description: 'Every frame the adapter delivers — most robust on Windows and Linux' },
  { value: 'ip', label: 'IP only', description: 'IPv4/IPv6 packets only' },
  { value: 'tcp', label: 'TCP only', description: 'TCP segments' },
  { value: 'udp', label: 'UDP only', description: 'UDP datagrams (incl. DNS)' },
  { value: 'dns', label: 'DNS only', description: 'DNS queries and responses (port 53)' },
  { value: 'icmp', label: 'ICMP only', description: 'Echo requests/replies and errors' },
];

export const DEFAULT_FILTER_PRESET = 'all';

export const SESSION_STATUSES = ['RUNNING', 'COMPLETED', 'STOPPED', 'FAILED'];

/** Status / severity palette (navy theme). The classic theme overrides via CSS variables. */
export const STATUS_COLORS = {
  normal: '#22C55E',
  suspicious: '#EAB308',
  high: '#F97316',
  critical: '#EF4444',
  inactive: '#64748B',
};

export const CLASSIC_STATUS_COLORS = {
  normal: '#39FF88',
  suspicious: '#D9A441',
  high: '#FF8A3D',
  critical: '#FF3B30',
  inactive: '#3D4B45',
};

export const SEVERITY_COLORS = {
  LOW: '#94A3B8',
  MEDIUM: '#EAB308',
  HIGH: '#F97316',
  CRITICAL: '#EF4444',
};

export const PROTOCOL_COLORS = {
  TCP: '#3B82F6',
  UDP: '#22D3EE',
  ICMP: '#F97316',
  DNS: '#A78BFA',
  OTHER: '#64748B',
};

export const CHART_COLORS = {
  blue: '#3B82F6',
  cyan: '#22D3EE',
  green: '#22C55E',
  yellow: '#EAB308',
  orange: '#F97316',
  red: '#EF4444',
  violet: '#A78BFA',
  grid: '#1E2A44',
  axis: '#64748B',
};

export function severityRank(severity) {
  return SEVERITY_RANK[severity] || 0;
}

/** Map an alert severity to the matching device-status colour key. */
export function severityToStatus(severity) {
  switch (severity) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
      return 'high';
    case 'MEDIUM':
    case 'LOW':
      return 'suspicious';
    default:
      return 'normal';
  }
}

/** Valid alert status transitions (API_REFERENCE: PATCH /api/threats/{id}). */
export const ALERT_TRANSITIONS = {
  OPEN: ['ACKNOWLEDGED', 'RESOLVED'],
  ACKNOWLEDGED: ['RESOLVED', 'OPEN'],
  RESOLVED: ['OPEN'],
};

export function canTransition(from, to) {
  return (ALERT_TRANSITIONS[from] || []).includes(to);
}

export const EMPTY_STATE_HINT = 'No data yet — start Live Monitoring or run a scenario in the Simulation Lab.';
