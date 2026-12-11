import { describe, expect, it } from 'vitest';
import {
  DEFAULT_RADII,
  compareIp,
  computeTopologyLayout,
  expandIPv6,
  layoutRadius,
  parseIPv4,
  tierOf,
} from './topologyLayout';

const node = (ip, device_type = 'client', is_internal = true) => ({ id: ip, ip, device_type, is_internal });
const dist = ([x, , z]) => Math.hypot(x, z);

describe('IP ordering', () => {
  it('parses IPv4 numerically', () => {
    expect(parseIPv4('192.168.1.10')).toBe(3232235786);
    expect(parseIPv4('256.1.1.1')).toBeNull();
    expect(parseIPv4('1.2.3')).toBeNull();
    expect(parseIPv4('a.b.c.d')).toBeNull();
  });

  it('expands IPv6', () => {
    expect(expandIPv6('::1')).toBe('00000000000000000000000000000001');
    expect(expandIPv6('fe80::1%eth0')).toBe('fe800000000000000000000000000001');
    expect(expandIPv6('::ffff:192.168.1.1')).toBe('00000000000000000000ffffc0a80101');
    expect(expandIPv6('1::2::3')).toBeNull();
    expect(expandIPv6('192.168.1.1')).toBeNull();
  });

  it('sorts numerically, IPv4 before IPv6 before other ids', () => {
    const ips = ['192.168.1.10', 'zz-host', '192.168.1.9', 'fe80::1', '10.0.0.66', '::1'];
    expect(ips.slice().sort(compareIp)).toEqual(['10.0.0.66', '192.168.1.9', '192.168.1.10', '::1', 'fe80::1', 'zz-host']);
  });
});

describe('computeTopologyLayout', () => {
  const nodes = [
    node('192.168.1.1', 'router'),
    node('192.168.1.10', 'server'),
    node('192.168.1.11', 'server'),
    node('192.168.1.20', 'client'),
    node('192.168.1.21', 'unknown'),
    node('192.168.1.22', 'client'),
    node('10.0.0.66', 'client', false),
    node('142.250.183.14', 'unknown', false),
  ];

  it('returns an empty map for no nodes', () => {
    expect(computeTopologyLayout([]).size).toBe(0);
    expect(computeTopologyLayout(null).size).toBe(0);
  });

  it('assigns tiers by device type and locality', () => {
    expect(tierOf(node('1.1.1.1', 'router'))).toBe('core');
    expect(tierOf(node('1.1.1.1', 'gateway', false))).toBe('core');
    expect(tierOf(node('1.1.1.1', 'server'))).toBe('inner');
    expect(tierOf(node('1.1.1.1', 'client'))).toBe('middle');
    expect(tierOf(node('1.1.1.1', 'unknown'))).toBe('middle');
    expect(tierOf(node('1.1.1.1', 'server', false))).toBe('outer');
  });

  it('places the router at the centre and rings outward by tier', () => {
    const pos = computeTopologyLayout(nodes);
    expect(pos.size).toBe(nodes.length);
    expect(dist(pos.get('192.168.1.1'))).toBe(0);
    const server = dist(pos.get('192.168.1.10'));
    const client = dist(pos.get('192.168.1.20'));
    const external = dist(pos.get('10.0.0.66'));
    expect(server).toBeCloseTo(DEFAULT_RADII.inner, 3);
    expect(client).toBeCloseTo(DEFAULT_RADII.middle, 3);
    expect(external).toBeCloseTo(DEFAULT_RADII.outer, 3);
    expect(server).toBeLessThan(client);
    expect(client).toBeLessThan(external);
  });

  it('is deterministic regardless of input order', () => {
    const a = computeTopologyLayout(nodes);
    const b = computeTopologyLayout(nodes.slice().reverse());
    for (const n of nodes) expect(b.get(n.id)).toEqual(a.get(n.id));
  });

  it('produces finite, distinct positions and ignores duplicates', () => {
    const pos = computeTopologyLayout([...nodes, nodes[3]]);
    expect(pos.size).toBe(nodes.length);
    const keys = new Set();
    for (const p of pos.values()) {
      p.forEach((v) => expect(Number.isFinite(v)).toBe(true));
      keys.add(p.join(','));
    }
    expect(keys.size).toBe(nodes.length);
  });

  it('overflows large tiers onto extra sub-rings without overlap', () => {
    const many = Array.from({ length: 60 }, (_, i) => node(`192.168.2.${i + 1}`, 'client'));
    const pos = computeTopologyLayout(many);
    const radii = new Set(Array.from(pos.values()).map((p) => dist(p).toFixed(2)));
    expect(radii.size).toBeGreaterThan(1);
    const pts = Array.from(pos.values());
    let minGap = Infinity;
    for (let i = 0; i < pts.length; i += 1) {
      for (let j = i + 1; j < pts.length; j += 1) {
        minGap = Math.min(minGap, Math.hypot(pts[i][0] - pts[j][0], pts[i][2] - pts[j][2]));
      }
    }
    expect(minGap).toBeGreaterThan(0.8);
    expect(layoutRadius(pos)).toBeGreaterThan(DEFAULT_RADII.middle);
  });

  it('keeps existing nodes in the same ring when a node is added', () => {
    const before = computeTopologyLayout(nodes);
    const after = computeTopologyLayout([...nodes, node('192.168.1.30', 'client')]);
    expect(dist(after.get('192.168.1.10'))).toBeCloseTo(dist(before.get('192.168.1.10')), 5);
    expect(after.get('192.168.1.1')).toEqual(before.get('192.168.1.1'));
  });

  it('spreads multiple routers/gateways around the centre', () => {
    const pos = computeTopologyLayout([node('192.168.1.1', 'router'), node('192.168.1.254', 'gateway'), node('192.168.1.10', 'server')]);
    expect(dist(pos.get('192.168.1.1'))).toBeGreaterThan(0);
    expect(dist(pos.get('192.168.1.10'))).toBeGreaterThan(dist(pos.get('192.168.1.1')));
  });
});
