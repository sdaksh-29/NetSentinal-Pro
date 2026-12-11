/**
 * Pure formatting helpers. Every function is null-safe and returns an
 * em dash ("—") when there is no value, so the UI never invents numbers.
 */

export const EMPTY = '—';

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);

/** Parse an ISO-8601 timestamp (or epoch ms) into epoch milliseconds, NaN if invalid. */
export function toMillis(value) {
  if (value == null || value === '') return NaN;
  if (typeof value === 'number') return Number.isFinite(value) ? value : NaN;
  if (value instanceof Date) return value.getTime();
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? NaN : ms;
}

/** 12840 → "12,840" */
export function formatNumber(value, { maximumFractionDigits = 0 } = {}) {
  if (!isNum(value)) return EMPTY;
  return value.toLocaleString('en-US', { maximumFractionDigits });
}

/** 12840 → "12.8K", 1_250_000 → "1.25M" */
export function formatCompact(value) {
  if (!isNum(value)) return EMPTY;
  const abs = Math.abs(value);
  if (abs < 1000) return formatNumber(value, { maximumFractionDigits: abs < 10 && !Number.isInteger(value) ? 1 : 0 });
  const units = [
    { v: 1e12, s: 'T' },
    { v: 1e9, s: 'B' },
    { v: 1e6, s: 'M' },
    { v: 1e3, s: 'K' },
  ];
  for (const u of units) {
    if (abs >= u.v) {
      const n = value / u.v;
      const digits = Math.abs(n) >= 100 ? 0 : Math.abs(n) >= 10 ? 1 : 2;
      return `${trimZeros(n.toFixed(digits))}${u.s}`;
    }
  }
  return String(value);
}

function trimZeros(str) {
  return str.includes('.') ? str.replace(/\.?0+$/, '') : str;
}

/** Bytes (binary multiples): 9876543 → "9.42 MB" */
export function formatBytes(bytes, { decimals = 2 } = {}) {
  if (!isNum(bytes)) return EMPTY;
  if (bytes === 0) return '0 B';
  const sign = bytes < 0 ? '-' : '';
  let v = Math.abs(bytes);
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  const fixed = i === 0 ? String(Math.round(v)) : trimZeros(v.toFixed(v >= 100 ? 1 : decimals));
  return `${sign}${fixed} ${units[i]}`;
}

/** Bits per second (decimal multiples, networking convention): 182400 → "182.4 Kbps" */
export function formatBps(bps) {
  if (!isNum(bps)) return EMPTY;
  if (bps === 0) return '0 bps';
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  let v = Math.abs(bps);
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i += 1;
  }
  const fixed = i === 0 ? trimZeros(v.toFixed(v < 10 ? 1 : 0)) : trimZeros(v.toFixed(v >= 100 ? 0 : 1));
  return `${bps < 0 ? '-' : ''}${fixed} ${units[i]}`;
}

/** Bytes-per-second value → bits-per-second string. */
export function formatBytesPerSecondAsBps(bytesPerSecond) {
  if (!isNum(bytesPerSecond)) return EMPTY;
  return formatBps(bytesPerSecond * 8);
}

/** 21.43 → "21.4" (rates) */
export function formatRate(value, digits = 1) {
  if (!isNum(value)) return EMPTY;
  if (value === 0) return '0';
  if (Math.abs(value) >= 1000) return formatCompact(value);
  return trimZeros(value.toFixed(digits));
}

export function formatPercent(value, digits = 0) {
  if (!isNum(value)) return EMPTY;
  return `${(value * 100).toFixed(digits)}%`;
}

const pad2 = (n) => String(n).padStart(2, '0');

/** 3725 → "01:02:05"; 93784 → "1d 02:03:04" */
export function formatUptime(totalSeconds) {
  if (!isNum(totalSeconds) || totalSeconds < 0) return EMPTY;
  const s = Math.floor(totalSeconds);
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const hms = `${pad2(hours)}:${pad2(mins)}:${pad2(secs)}`;
  return days > 0 ? `${days}d ${hms}` : hms;
}

/** 75 → "1m 15s", 12 → "12s", 3720 → "1h 2m" */
export function formatDuration(totalSeconds) {
  if (!isNum(totalSeconds) || totalSeconds < 0) return EMPTY;
  const s = Math.round(totalSeconds);
  if (s < 60) return `${s}s`;
  const mins = Math.floor(s / 60);
  if (mins < 60) return `${mins}m ${s % 60}s`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ${mins % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

/** Local time "13:45:07" */
export function formatTime(value) {
  const ms = toMillis(value);
  if (Number.isNaN(ms)) return EMPTY;
  const d = new Date(ms);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

/** Local date "2026-11-22" */
export function formatDate(value) {
  const ms = toMillis(value);
  if (Number.isNaN(ms)) return EMPTY;
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

/** Local "2026-11-22 13:45:07" */
export function formatDateTime(value) {
  const ms = toMillis(value);
  if (Number.isNaN(ms)) return EMPTY;
  return `${formatDate(ms)} ${formatTime(ms)}`;
}

/** Short chart tick label: HH:MM (or MM-DD HH:MM for long ranges). */
export function formatChartTime(value, { withDate = false, withSeconds = false } = {}) {
  const ms = toMillis(value);
  if (Number.isNaN(ms)) return '';
  const d = new Date(ms);
  const hm = `${pad2(d.getHours())}:${pad2(d.getMinutes())}${withSeconds ? `:${pad2(d.getSeconds())}` : ''}`;
  return withDate ? `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hm}` : hm;
}

/** "5s ago", "3m ago", "2h ago", "4d ago"; future timestamps clamp to "just now". */
export function formatRelative(value, now = Date.now()) {
  const ms = toMillis(value);
  if (Number.isNaN(ms)) return EMPTY;
  const diff = Math.max(0, Math.round((now - ms) / 1000));
  if (diff < 5) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/** "192.168.1.7:443", "[fe80::1]:443", "10.0.0.1" (no port) */
export function formatEndpoint(ip, port) {
  if (!ip) return EMPTY;
  const host = ip.includes(':') && port != null ? `[${ip}]` : ip;
  return port == null || port === '' ? host : `${host}:${port}`;
}

/** Alert source/target labels — distributed patterns (e.g. SYN flood, ICMP sweep) have no single IP. */
export function alertSource(alert) {
  return (alert && alert.source_ip) || 'multiple sources';
}

export function alertTarget(alert) {
  return (alert && alert.destination_ip) || 'multiple hosts';
}

export function formatAlertRoute(alert) {
  return `${alertSource(alert)} → ${alertTarget(alert)}`;
}

/** "PORT_SCAN" → "Port scan" */
export function humanizeEnum(value) {
  if (!value) return EMPTY;
  const s = String(value).replace(/[_.]+/g, ' ').toLowerCase().trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Today's local date as YYYY-MM-DD (for date inputs). */
export function todayLocalISO(now = new Date()) {
  return `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}`;
}

function parseLocalDate(ymd) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(ymd || '');
  if (!m) return null;
  return { y: Number(m[1]), mo: Number(m[2]) - 1, d: Number(m[3]) };
}

/** "2026-11-22" → ISO UTC instant of local midnight (start of that local day), or undefined. */
export function localDayStartISO(ymd) {
  const p = parseLocalDate(ymd);
  return p ? new Date(p.y, p.mo, p.d, 0, 0, 0, 0).toISOString() : undefined;
}

/** "2026-11-22" → ISO UTC instant of the last millisecond of that local day, or undefined. */
export function localDayEndISO(ymd) {
  const p = parseLocalDate(ymd);
  return p ? new Date(p.y, p.mo, p.d, 23, 59, 59, 999).toISOString() : undefined;
}

/** Truncate long strings with an ellipsis. */
export function truncate(value, max = 80) {
  if (value == null) return '';
  const s = String(value);
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Operator display name → initials ("Lab Operator" → "LO"). */
export function initials(name) {
  if (!name || !String(name).trim()) return 'OP';
  const parts = String(name).trim().split(/\s+/).filter(Boolean);
  const letters = parts.length === 1 ? parts[0].slice(0, 2) : parts[0][0] + parts[parts.length - 1][0];
  return letters.toUpperCase();
}
