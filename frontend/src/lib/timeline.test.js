import { describe, expect, it } from 'vitest';
import { bucketAlerts } from './timeline';

const now = Date.UTC(2026, 10, 22, 14, 0, 0);
const at = (minAgo, severity, ip = '10.0.0.66') => ({ id: `${minAgo}-${severity}`, severity, source_ip: ip, detected_at: new Date(now - minAgo * 60000 + 1000).toISOString() });

describe('bucketAlerts', () => {
  it('creates a fixed number of buckets ending at now', () => {
    const b = bucketAlerts([], { now, windowMs: 3600000, bucketMs: 60000 });
    expect(b).toHaveLength(60);
    expect(b[59].end).toBe(now);
    expect(b.every((x) => x.total === 0 && x.maxSeverity === null)).toBe(true);
  });

  it('counts alerts per severity and tracks the max severity', () => {
    const b = bucketAlerts([at(1, 'LOW'), at(1, 'CRITICAL'), at(1, 'HIGH', '1.2.3.4'), at(5, 'MEDIUM')], { now, windowMs: 600000, bucketMs: 60000 });
    const last = b[b.length - 1];
    expect(last.total).toBe(3);
    expect(last.CRITICAL).toBe(1);
    expect(last.maxSeverity).toBe('CRITICAL');
    expect(last.ips).toEqual(['10.0.0.66', '1.2.3.4']);
    expect(b.reduce((n, x) => n + x.total, 0)).toBe(4);
  });

  it('ignores alerts outside the window and invalid timestamps', () => {
    const b = bucketAlerts([at(120, 'HIGH'), { severity: 'HIGH', detected_at: 'nope' }, null], { now, windowMs: 600000, bucketMs: 60000 });
    expect(b.reduce((n, x) => n + x.total, 0)).toBe(0);
  });
});
