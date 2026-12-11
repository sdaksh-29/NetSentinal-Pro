/**
 * Stable tiered radial layout for the 3D network topology.
 *
 *   core   (centre)      router / gateway
 *   inner  ring          internal servers
 *   middle ring          internal clients and unknown devices
 *   outer  ring          external hosts (is_internal === false)
 *
 * Nodes inside a tier are ordered by IP address (numeric for IPv4), so the
 * same set of nodes always produces the same positions regardless of the order
 * the backend sends them in. Large tiers overflow onto additional concentric
 * sub-rings instead of overlapping.
 *
 * Pure functions only — no three.js imports — so they can be unit tested.
 */

export const DEFAULT_RADII = { core: 1.5, inner: 3.8, middle: 6.2, outer: 9.2 };
export const DEFAULT_CAPACITY = { inner: 14, middle: 22, outer: 26 };
export const SUB_RING_GAP = 1.35;

const TIER_Y = { core: 0.35, inner: 0, middle: -0.15, outer: 0.25 };
const TIER_STAGGER = { core: 0, inner: 0.25, middle: 0.35, outer: 0.6 };
const TIER_PHASE = { core: 0, inner: Math.PI / 14, middle: Math.PI / 22 + 0.11, outer: Math.PI / 9 + 0.05 };

/** Parse an IPv4 address into an unsigned 32-bit integer, or null. */
export function parseIPv4(ip) {
  if (typeof ip !== 'string') return null;
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

/** Expand an IPv6 address to a fixed-width lowercase hex string (for ordering), or null. */
export function expandIPv6(ip) {
  if (typeof ip !== 'string' || !ip.includes(':')) return null;
  let addr = ip.trim().toLowerCase();
  const zone = addr.indexOf('%');
  if (zone >= 0) addr = addr.slice(0, zone);
  // Embedded IPv4 tail (e.g. ::ffff:192.168.1.1)
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (v4 == null) return null;
    const hi = Math.floor(v4 / 65536).toString(16);
    const lo = (v4 % 65536).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...rest];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, '0')).join('');
}

/** Comparator: IPv4 (numeric) < IPv6 (expanded) < anything else (string). */
export function compareIp(a, b) {
  const a4 = parseIPv4(a);
  const b4 = parseIPv4(b);
  if (a4 != null && b4 != null) return a4 - b4;
  if (a4 != null) return -1;
  if (b4 != null) return 1;
  const a6 = expandIPv6(a);
  const b6 = expandIPv6(b);
  if (a6 != null && b6 != null) return a6 < b6 ? -1 : a6 > b6 ? 1 : 0;
  if (a6 != null) return -1;
  if (b6 != null) return 1;
  const sa = String(a ?? '');
  const sb = String(b ?? '');
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}

/** Which ring a topology node belongs to. */
export function tierOf(node) {
  const type = node && node.device_type;
  if (type === 'router' || type === 'gateway') return 'core';
  if (node && node.is_internal === false) return 'outer';
  if (type === 'server') return 'inner';
  return 'middle';
}

function sortNodes(list) {
  return list.slice().sort((x, y) => {
    const c = compareIp(x.ip ?? x.id, y.ip ?? y.id);
    if (c !== 0) return c;
    const ix = String(x.id);
    const iy = String(y.id);
    return ix < iy ? -1 : ix > iy ? 1 : 0;
  });
}

function round(n) {
  return Math.round(n * 1e4) / 1e4;
}

function placeRing(list, tier, radius, capacity, positions) {
  const total = list.length;
  if (total === 0) return;
  const rings = Math.ceil(total / capacity);
  for (let ring = 0; ring < rings; ring += 1) {
    const start = ring * capacity;
    const members = list.slice(start, start + capacity);
    const r = radius + ring * SUB_RING_GAP;
    const count = members.length;
    // Alternate sub-rings are rotated by half a step so nodes don't line up radially.
    const phase = TIER_PHASE[tier] + (ring % 2 === 1 ? Math.PI / Math.max(count, 1) : 0);
    members.forEach((node, i) => {
      const angle = phase + (2 * Math.PI * i) / count;
      const stagger = TIER_STAGGER[tier] * (i % 2 === 0 ? 1 : -1);
      positions.set(node.id, [round(r * Math.cos(angle)), round(TIER_Y[tier] + stagger), round(r * Math.sin(angle))]);
    });
  }
}

/**
 * Compute positions for every node.
 * @param {Array<{id:string, ip?:string, device_type?:string, is_internal?:boolean}>} nodes
 * @returns {Map<string, [number, number, number]>}
 */
export function computeTopologyLayout(nodes, { radii = DEFAULT_RADII, capacity = DEFAULT_CAPACITY } = {}) {
  const tiers = { core: [], inner: [], middle: [], outer: [] };
  const seen = new Set();
  for (const node of Array.isArray(nodes) ? nodes : []) {
    if (!node || node.id == null || seen.has(node.id)) continue;
    seen.add(node.id);
    tiers[tierOf(node)].push(node);
  }
  const positions = new Map();

  const core = sortNodes(tiers.core);
  if (core.length === 1) {
    positions.set(core[0].id, [0, TIER_Y.core, 0]);
  } else if (core.length > 1) {
    const r = Math.max(radii.core, core.length * 0.45);
    core.forEach((node, i) => {
      const angle = (2 * Math.PI * i) / core.length;
      positions.set(node.id, [round(r * Math.cos(angle)), TIER_Y.core, round(r * Math.sin(angle))]);
    });
  }

  // Keep rings outside the core cluster even when many routers/gateways exist.
  const coreExtent = core.length > 1 ? Math.max(radii.core, core.length * 0.45) : 0;
  const inner = Math.max(radii.inner, coreExtent + 2);
  const innerRings = Math.max(1, Math.ceil(tiers.inner.length / capacity.inner));
  const middle = Math.max(radii.middle, inner + (innerRings - 1) * SUB_RING_GAP + 2);
  const middleRings = Math.max(1, Math.ceil(tiers.middle.length / capacity.middle));
  const outer = Math.max(radii.outer, middle + (middleRings - 1) * SUB_RING_GAP + 2.5);

  placeRing(sortNodes(tiers.inner), 'inner', inner, capacity.inner, positions);
  placeRing(sortNodes(tiers.middle), 'middle', middle, capacity.middle, positions);
  placeRing(sortNodes(tiers.outer), 'outer', outer, capacity.outer, positions);
  return positions;
}

/** Largest horizontal distance of any node from the origin (used to frame the camera). */
export function layoutRadius(positions) {
  let max = 0;
  for (const [x, , z] of positions.values()) {
    const d = Math.hypot(x, z);
    if (d > max) max = d;
  }
  return max;
}

/** Default camera position that frames a layout of the given radius (incl. the near side of the outer ring). */
export function cameraPositionFor(radius) {
  const r = Math.max(radius, 6);
  return [0, round(r * 1.2), round(r * 2.05)];
}
