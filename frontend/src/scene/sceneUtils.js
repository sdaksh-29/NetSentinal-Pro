import * as THREE from 'three';
import { CLASSIC_STATUS_COLORS, STATUS_COLORS } from '../lib/constants';

/** Scene colours for the active theme. */
export function scenePalette(theme) {
  const classic = theme === 'classic';
  return {
    classic,
    bg: classic ? '#0A0E0F' : '#070B14',
    gridMajor: classic ? '#1B6B3A' : '#1E2A44',
    gridMinor: classic ? '#0F1A14' : '#0D1528',
    status: classic ? CLASSIC_STATUS_COLORS : STATUS_COLORS,
    edgeNormal: classic ? '#2E9E5B' : '#4C7FD0',
    edgeInactive: classic ? '#2A3338' : '#2A3A5C',
    accent: classic ? '#39FF88' : '#3B82F6',
    accent2: classic ? '#39FF88' : '#22D3EE',
    particles: classic ? '#39FF88' : '#5B8DEF',
    ringGuide: classic ? '#1B6B3A' : '#22D3EE',
    light: classic ? '#39FF88' : '#7FA7FF',
    label: classic ? '#9FACA5' : '#9AA8C0',
  };
}

export { NODE_SIZES, nodeSize } from './nodeMetrics';

/** Deterministic pseudo-random seed from an id (keeps render pure, no Math.random). */
export function hashString(s) {
  let h = 2166136261;
  const str = String(s);
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** Lazily created, shared unit geometries (scaled per node) — never recreated per frame. */
const geometryCache = new Map();
export function sharedGeometry(kind) {
  if (geometryCache.has(kind)) return geometryCache.get(kind);
  let g;
  switch (kind) {
    case 'router':
      g = new THREE.OctahedronGeometry(1, 0);
      break;
    case 'gateway':
      g = new THREE.CylinderGeometry(0.85, 0.85, 1.1, 6, 1);
      break;
    case 'server':
      g = new THREE.BoxGeometry(1.3, 1.3, 1.3);
      break;
    case 'client':
      g = new THREE.SphereGeometry(1, 24, 16);
      break;
    case 'unknown':
      g = new THREE.IcosahedronGeometry(1, 0);
      break;
    case 'glow':
      g = new THREE.SphereGeometry(1, 16, 12);
      break;
    case 'hit':
      g = new THREE.SphereGeometry(1, 8, 6);
      break;
    case 'pulse':
      g = new THREE.SphereGeometry(1, 8, 6);
      break;
    case 'selection':
      g = new THREE.RingGeometry(1, 1.08, 64);
      break;
    case 'shockring':
      g = new THREE.RingGeometry(1, 1.045, 96);
      break;
    case 'halo': {
      const pts = [];
      const seg = 64;
      for (let i = 0; i < seg; i += 1) {
        const a = (i / seg) * Math.PI * 2;
        pts.push(new THREE.Vector3(Math.cos(a), 0, Math.sin(a)));
      }
      g = new THREE.BufferGeometry().setFromPoints(pts);
      break;
    }
    default:
      g = new THREE.SphereGeometry(1, 12, 8);
  }
  geometryCache.set(kind, g);
  return g;
}

/**
 * Animated node positions shared by nodes and edges.
 * Targets come from the (pure) layout; current positions ease towards them.
 */
export class PositionStore {
  constructor() {
    this.current = new Map();
    this.target = new Map();
    this.tmp = new THREE.Vector3();
  }

  setTargets(targets) {
    this.target = targets;
    for (const [id, p] of targets) {
      if (!this.current.has(id)) this.current.set(id, new THREE.Vector3(p[0], p[1], p[2]));
    }
    for (const id of Array.from(this.current.keys())) {
      if (!targets.has(id)) this.current.delete(id);
    }
  }

  get(id) {
    return this.current.get(id);
  }

  /** Ease all positions toward their targets; `alpha` 0..1 (1 = jump). */
  step(alpha) {
    for (const [id, v] of this.current) {
      const t = this.target.get(id);
      if (!t) continue;
      this.tmp.set(t[0], t[1], t[2]);
      if (alpha >= 1 || v.distanceToSquared(this.tmp) < 1e-6) v.copy(this.tmp);
      else v.lerp(this.tmp, alpha);
    }
  }
}
