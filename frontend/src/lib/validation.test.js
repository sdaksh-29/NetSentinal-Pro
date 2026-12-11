import { describe, expect, it } from 'vitest';
import { parseList, validateCidr, validateDateRange, validateIpSearch, validateNumber } from './validation';

describe('validation', () => {
  it('validates IP search text', () => {
    expect(validateIpSearch('')).toBeNull();
    expect(validateIpSearch('192.168.1')).toBeNull();
    expect(validateIpSearch('fe80::1')).toBeNull();
    expect(validateIpSearch('drop table')).toMatch(/IP address/);
  });

  it('validates date ranges', () => {
    expect(validateDateRange('', '')).toBeNull();
    expect(validateDateRange('2026-11-20', '2026-11-22')).toBeNull();
    expect(validateDateRange('2026-11-22', '2026-11-20')).toEqual({ field: 'to', message: 'End date must be on or after the start date.' });
    expect(validateDateRange('', '', { required: true }).field).toBe('from');
    expect(validateDateRange('2026-13-45', '')?.field).toBe('from');
    expect(validateDateRange('2026-11-25', '2026-11-26', { allowFuture: false, today: '2026-11-22' })?.message).toMatch(/future/);
  });

  it('validates CIDR notation', () => {
    expect(validateCidr('192.168.0.0/16')).toBeNull();
    expect(validateCidr('10.0.0.0/8')).toBeNull();
    expect(validateCidr('0.0.0.0/0')).toBeNull();
    expect(validateCidr('fd00::/8')).toBeNull();
    expect(validateCidr('192.168.1.10/24')).toMatch(/host bits/);
    expect(validateCidr('192.168.0.0')).toMatch(/CIDR/);
    expect(validateCidr('300.1.1.0/24')).toMatch(/IPv4/);
    expect(validateCidr('10.0.0.0/33')).toMatch(/between 0 and 32/);
    expect(validateCidr('')).toMatch(/CIDR/);
  });

  it('validates numbers', () => {
    expect(validateNumber(5, { min: 1, max: 10 })).toBeNull();
    expect(validateNumber('', { label: 'Speed' })).toBe('Speed is required.');
    expect(validateNumber('abc')).toMatch(/number/);
    expect(validateNumber(1.5, { integer: true, label: 'Seed' })).toBe('Seed must be a whole number.');
    expect(validateNumber(0.1, { min: 0.25, label: 'Speed' })).toBe('Speed must be at least 0.25.');
    expect(validateNumber(9, { max: 5, label: 'Speed' })).toBe('Speed must be at most 5.');
  });

  it('parses comma lists', () => {
    expect(parseList('HIGH,CRITICAL')).toEqual(['HIGH', 'CRITICAL']);
    expect(parseList('')).toEqual([]);
    expect(parseList(null)).toEqual([]);
  });
});
