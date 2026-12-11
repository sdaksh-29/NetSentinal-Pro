import { describe, expect, it } from 'vitest';
import {
  EMPTY,
  formatAlertRoute,
  formatBps,
  formatBytes,
  formatCompact,
  formatDuration,
  formatEndpoint,
  formatNumber,
  formatRate,
  formatRelative,
  formatUptime,
  humanizeEnum,
  initials,
  localDayEndISO,
  localDayStartISO,
  toMillis,
  truncate,
} from './format';

describe('format helpers', () => {
  it('never invents numbers for missing values', () => {
    for (const fn of [formatNumber, formatCompact, formatBytes, formatBps, formatRate, formatUptime, formatDuration]) {
      expect(fn(null)).toBe(EMPTY);
      expect(fn(undefined)).toBe(EMPTY);
      expect(fn(Number.NaN)).toBe(EMPTY);
    }
  });

  it('formats integers with separators', () => {
    expect(formatNumber(12840)).toBe('12,840');
    expect(formatNumber(0)).toBe('0');
  });

  it('formats compact numbers', () => {
    expect(formatCompact(999)).toBe('999');
    expect(formatCompact(12840)).toBe('12.8K');
    expect(formatCompact(1250000)).toBe('1.25M');
    expect(formatCompact(2000000000)).toBe('2B');
  });

  it('formats bytes in binary units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(9876543)).toBe('9.42 MB');
    expect(formatBytes(50 * 1024 * 1024)).toBe('50 MB');
  });

  it('formats throughput in decimal bit units', () => {
    expect(formatBps(0)).toBe('0 bps');
    expect(formatBps(950)).toBe('950 bps');
    expect(formatBps(182400)).toBe('182 Kbps');
    expect(formatBps(1500000)).toBe('1.5 Mbps');
    expect(formatBps(2.5e9)).toBe('2.5 Gbps');
  });

  it('formats rates', () => {
    expect(formatRate(21.43)).toBe('21.4');
    expect(formatRate(0)).toBe('0');
    expect(formatRate(5)).toBe('5');
  });

  it('formats uptime and durations', () => {
    expect(formatUptime(3725)).toBe('01:02:05');
    expect(formatUptime(93784)).toBe('1d 02:03:04');
    expect(formatUptime(-1)).toBe(EMPTY);
    expect(formatDuration(12)).toBe('12s');
    expect(formatDuration(75)).toBe('1m 15s');
    expect(formatDuration(3720)).toBe('1h 2m');
  });

  it('formats relative times and parses timestamps', () => {
    const now = Date.parse('2026-11-22T13:45:00Z');
    expect(formatRelative('2026-11-22T13:44:58Z', now)).toBe('just now');
    expect(formatRelative('2026-11-22T13:44:30Z', now)).toBe('30s ago');
    expect(formatRelative('2026-11-22T13:40:00Z', now)).toBe('5m ago');
    expect(formatRelative('2026-11-22T10:45:00Z', now)).toBe('3h ago');
    expect(formatRelative('2026-11-20T13:45:00Z', now)).toBe('2d ago');
    expect(formatRelative('garbage', now)).toBe(EMPTY);
    expect(Number.isNaN(toMillis('not a date'))).toBe(true);
    expect(toMillis('2026-11-22T13:45:00.123Z')).toBe(Date.UTC(2026, 10, 22, 13, 45, 0, 123));
  });

  it('formats endpoints for IPv4 and IPv6', () => {
    expect(formatEndpoint('192.168.1.7', 443)).toBe('192.168.1.7:443');
    expect(formatEndpoint('fe80::1', 443)).toBe('[fe80::1]:443');
    expect(formatEndpoint('10.0.0.1', null)).toBe('10.0.0.1');
    expect(formatEndpoint(null, 1)).toBe(EMPTY);
  });

  it('humanizes enums, truncates and builds initials', () => {
    expect(humanizeEnum('PORT_SCAN')).toBe('Port scan');
    expect(humanizeEnum('port_scan.distinct_ports')).toBe('Port scan distinct ports');
    expect(truncate('abcdef', 4)).toBe('abc…');
    expect(initials('Lab Operator')).toBe('LO');
    expect(initials('operator')).toBe('OP');
    expect(initials('')).toBe('OP');
  });

  it('converts local calendar days to ISO instants for API date filters', () => {
    const start = new Date(localDayStartISO('2026-11-22'));
    expect([start.getFullYear(), start.getMonth(), start.getDate(), start.getHours(), start.getMinutes()]).toEqual([2026, 10, 22, 0, 0]);
    const end = new Date(localDayEndISO('2026-11-22'));
    expect([end.getDate(), end.getHours(), end.getMinutes(), end.getSeconds()]).toEqual([22, 23, 59, 59]);
    expect(localDayStartISO('')).toBeUndefined();
    expect(localDayEndISO('22/11/2026')).toBeUndefined();
  });

  it('labels distributed alerts without a single source or target', () => {
    expect(formatAlertRoute({ source_ip: '10.0.0.66', destination_ip: '192.168.1.10' })).toBe('10.0.0.66 → 192.168.1.10');
    expect(formatAlertRoute({ source_ip: null, destination_ip: '192.168.1.10' })).toBe('multiple sources → 192.168.1.10');
    expect(formatAlertRoute({ source_ip: '10.0.0.66', destination_ip: null })).toBe('10.0.0.66 → multiple hosts');
  });
});
