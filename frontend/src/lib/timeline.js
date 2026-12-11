import { SEVERITIES } from './constants';
import { toMillis } from './format';

/**
 * Bucket alerts into fixed time slots for the threat timeline.
 * Returns `count` buckets ending at `now`, each `{ start, end, total, LOW, MEDIUM, HIGH, CRITICAL, maxSeverity, ips }`.
 */
export function bucketAlerts(alerts, { now = Date.now(), windowMs = 60 * 60 * 1000, bucketMs = 60 * 1000, field = 'detected_at' } = {}) {
  const count = Math.max(1, Math.round(windowMs / bucketMs));
  const end = Math.ceil(now / bucketMs) * bucketMs;
  const start = end - count * bucketMs;
  const buckets = Array.from({ length: count }, (_, i) => ({
    start: start + i * bucketMs,
    end: start + (i + 1) * bucketMs,
    total: 0,
    LOW: 0,
    MEDIUM: 0,
    HIGH: 0,
    CRITICAL: 0,
    maxSeverity: null,
    ips: [],
  }));
  for (const a of Array.isArray(alerts) ? alerts : []) {
    const t = toMillis(a && a[field]);
    if (Number.isNaN(t) || t < start || t >= end) continue;
    const b = buckets[Math.floor((t - start) / bucketMs)];
    const sev = SEVERITIES.includes(a.severity) ? a.severity : 'LOW';
    b[sev] += 1;
    b.total += 1;
    if (!b.maxSeverity || SEVERITIES.indexOf(sev) > SEVERITIES.indexOf(b.maxSeverity)) b.maxSeverity = sev;
    if (a.source_ip && !b.ips.includes(a.source_ip) && b.ips.length < 5) b.ips.push(a.source_ip);
  }
  return buckets;
}

export const TIMELINE_WINDOWS = {
  '10m': { windowMs: 10 * 60 * 1000, bucketMs: 10 * 1000, label: 'Last 10 min' },
  '1h': { windowMs: 60 * 60 * 1000, bucketMs: 60 * 1000, label: 'Last hour' },
  '6h': { windowMs: 6 * 60 * 60 * 1000, bucketMs: 6 * 60 * 1000, label: 'Last 6 h' },
};
