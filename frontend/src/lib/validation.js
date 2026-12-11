/**
 * Client-side validation helpers (the backend validates again; these give
 * immediate, clear messages).
 */
import { parseIPv4 } from './topologyLayout';

/** Search text for IP substring filters: digits, hex letters, '.', ':' only. */
export function validateIpSearch(value) {
  const v = (value || '').trim();
  if (v === '') return null;
  if (v.length > 45) return 'Search text is too long (max 45 characters).';
  if (!/^[0-9a-fA-F:.]+$/.test(v)) return 'Search by IP address — use digits, dots (IPv4) or hex and colons (IPv6).';
  return null;
}

/** YYYY-MM-DD strings; `to` must not be before `from`. */
export function validateDateRange(from, to, { required = false, allowFuture = true, today } = {}) {
  const re = /^\d{4}-\d{2}-\d{2}$/;
  if (required && !from) return { field: 'from', message: 'Choose a start date.' };
  if (required && !to) return { field: 'to', message: 'Choose an end date.' };
  if (from && (!re.test(from) || Number.isNaN(Date.parse(from)))) return { field: 'from', message: 'Start date is not a valid date.' };
  if (to && (!re.test(to) || Number.isNaN(Date.parse(to)))) return { field: 'to', message: 'End date is not a valid date.' };
  if (from && to && from > to) return { field: 'to', message: 'End date must be on or after the start date.' };
  if (!allowFuture && today) {
    if (from && from > today) return { field: 'from', message: 'Start date cannot be in the future.' };
    if (to && to > today) return { field: 'to', message: 'End date cannot be in the future.' };
  }
  return null;
}

/** IPv4 CIDR ("192.168.0.0/16") or IPv6 CIDR ("fd00::/8"). Returns an error message or null. */
export function validateCidr(value) {
  const v = (value || '').trim();
  if (!v) return 'Enter a network in CIDR notation, e.g. 192.168.0.0/16';
  const parts = v.split('/');
  if (parts.length !== 2 || parts[1] === '' || !/^\d{1,3}$/.test(parts[1])) return `“${v}” is not in CIDR notation (address/prefix), e.g. 10.0.0.0/8`;
  const prefix = Number(parts[1]);
  if (parts[0].includes(':')) {
    if (!/^[0-9a-fA-F:]+$/.test(parts[0]) || (parts[0].match(/::/g) || []).length > 1) return `“${parts[0]}” is not a valid IPv6 address`;
    if (prefix > 128) return 'IPv6 prefix length must be between 0 and 128';
    return null;
  }
  const ip = parseIPv4(parts[0]);
  if (ip == null) return `“${parts[0]}” is not a valid IPv4 address`;
  if (prefix > 32) return 'IPv4 prefix length must be between 0 and 32';
  const hostBits = 32 - prefix;
  if (hostBits > 0 && hostBits < 32 && ip % 2 ** hostBits !== 0) return `“${v}” has host bits set — did you mean the network address?`;
  return null;
}

/** Numeric field within [min, max]; integers when `integer`. Returns an error message or null. */
export function validateNumber(value, { min, max, integer = false, label = 'Value' } = {}) {
  if (value === '' || value == null) return `${label} is required.`;
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return `${label} must be a number.`;
  if (integer && !Number.isInteger(n)) return `${label} must be a whole number.`;
  if (min != null && n < min) return `${label} must be at least ${min}.`;
  if (max != null && n > max) return `${label} must be at most ${max}.`;
  return null;
}

export function parseList(value) {
  if (!value) return [];
  return String(value)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}
