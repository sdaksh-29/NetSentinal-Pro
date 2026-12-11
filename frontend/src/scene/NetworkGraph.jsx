import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { OrbitControls } from '@react-three/drei';
import * as THREE from 'three';
import NetworkNode from './NetworkNode';
import ConnectionLine from './ConnectionLine';
import ShockwaveRing from './ShockwaveRing';
import AmbientParticles from './AmbientParticles';
import { PositionStore, nodeSize, scenePalette, sharedGeometry } from './sceneUtils';
import { cameraPositionFor, computeTopologyLayout, layoutRadius, tierOf } from '../lib/topologyLayout';

const MAX_BURSTS = 6;
const BURST_INTERVAL = { critical: 2.4, high: 4.2 };
const ZERO = new THREE.Vector3(0, 0, 0);

/**
 * Frame-accurate shockwave controller (from the original NetSentinel), now
 * limited to high/critical nodes and rate-limited per node and globally.
 */
function PulseController({ nodes, positions, reducedMotion, onSpawn, activeBursts }) {
  const timers = useRef(new Map());
  useFrame((_, delta) => {
    if (reducedMotion) return;
    for (const node of nodes) {
      const interval = BURST_INTERVAL[node.status];
      if (!interval) {
        timers.current.delete(node.id);
        continue;
      }
      const elapsed = timers.current.has(node.id) ? timers.current.get(node.id) + delta : interval;
      if (elapsed >= interval && activeBursts.current < MAX_BURSTS && positions.get(node.id)) {
        onSpawn(node);
        timers.current.set(node.id, 0);
      } else {
        timers.current.set(node.id, Math.min(elapsed, interval));
      }
    }
  });
  return null;
}

/** Eases node positions toward their layout targets every frame. */
function LayoutAnimator({ positions, reducedMotion }) {
  useFrame((_, delta) => {
    positions.step(reducedMotion ? 1 : 1 - Math.pow(0.02, delta));
  });
  return null;
}

/** Animated "reset camera" and auto-framing when the layout grows (until the user moves the camera). */
function CameraRig({ resetToken, radius, reducedMotion }) {
  const camera = useThree((s) => s.camera);
  const controls = useThree((s) => s.controls);
  const anim = useRef(null);
  const interacted = useRef(false);
  const fittedRadius = useRef(radius);

  const animateTo = useCallback(
    (r) => {
      const to = new THREE.Vector3(...cameraPositionFor(r));
      if (reducedMotion) {
        camera.position.copy(to);
        if (controls) {
          controls.target.copy(ZERO);
          controls.update();
        }
        anim.current = null;
        return;
      }
      anim.current = { from: camera.position.clone(), to, fromTarget: controls ? controls.target.clone() : ZERO.clone(), t: 0 };
    },
    [camera, controls, reducedMotion],
  );

  useEffect(() => {
    if (!controls) return undefined;
    const onStart = () => {
      interacted.current = true;
      anim.current = null;
    };
    controls.addEventListener('start', onStart);
    return () => controls.removeEventListener('start', onStart);
  }, [controls]);

  useEffect(() => {
    if (resetToken > 0) {
      interacted.current = false;
      fittedRadius.current = radius;
      animateTo(radius);
    }
    // only on explicit reset requests
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetToken]);

  useEffect(() => {
    if (interacted.current) return;
    const prev = Math.max(fittedRadius.current, 6);
    const next = Math.max(radius, 6);
    if (Math.abs(next - prev) / prev > 0.15) {
      fittedRadius.current = radius;
      animateTo(radius);
    }
  }, [radius, animateTo]);

  useFrame((_, delta) => {
    const a = anim.current;
    if (!a) return;
    a.t = Math.min(1, a.t + delta / 0.8);
    const e = 1 - Math.pow(1 - a.t, 3);
    camera.position.lerpVectors(a.from, a.to, e);
    if (controls) {
      controls.target.lerpVectors(a.fromTarget, ZERO, e);
      controls.update();
    }
    if (a.t >= 1) anim.current = null;
  });
  return null;
}

/** Faint concentric guides at the ring radii (radar look; explains the tiers). */
function RingGuides({ radii, color }) {
  return radii.map((r) => (
    <lineLoop key={r} geometry={sharedGeometry('halo')} scale={r} position={[0, -1.1, 0]} raycast={() => null}>
      <lineBasicMaterial color={color} transparent opacity={0.09} depthWrite={false} />
    </lineLoop>
  ));
}

/**
 * Positions the DOM labels/tooltip (see NodeLabel.jsx) every frame by projecting
 * the animated node positions into screen space.
 */
function LabelProjector({ positions, registry }) {
  const camera = useThree((s) => s.camera);
  const size = useThree((s) => s.size);
  const [v] = useState(() => new THREE.Vector3());
  useFrame(() => {
    if (!registry) return;
    for (const entry of registry.entries.values()) {
      const el = entry.el;
      const p = positions.get(entry.nodeId);
      if (!el) continue;
      if (!p) {
        el.style.visibility = 'hidden';
        continue;
      }
      v.set(p.x, p.y + entry.dy, p.z).project(camera);
      if (v.z < -1 || v.z > 1) {
        el.style.visibility = 'hidden';
        continue;
      }
      const x = (v.x * 0.5 + 0.5) * size.width;
      const y = (-v.y * 0.5 + 0.5) * size.height;
      el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, ${entry.anchor === 'bottom' ? '-100%' : '0'})`;
      el.style.visibility = 'visible';
    }
  });
  return null;
}

function SceneContents({
  topology,
  selectedId,
  hoveredId,
  onSelect,
  onHover,
  autoRotate,
  reducedMotion,
  palette,
  compact,
  resetToken,
  labelRegistry,
}) {
  const nodes = useMemo(() => (topology && Array.isArray(topology.nodes) ? topology.nodes : []), [topology]);
  const edges = useMemo(() => (topology && Array.isArray(topology.edges) ? topology.edges : []), [topology]);

  // Layout depends only on node identity/type/locality, not on counters → stable between ticks.
  const layoutKey = useMemo(
    () =>
      nodes
        .map((n) => `${n.id}|${n.device_type}|${n.is_internal === false ? 0 : 1}`)
        .sort()
        .join(','),
    [nodes],
  );
  const layout = useMemo(() => computeTopologyLayout(nodes), [layoutKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const radius = useMemo(() => layoutRadius(layout), [layout]);

  const [positions] = useState(() => new PositionStore());
  useLayoutEffect(() => {
    positions.setTargets(layout);
  }, [layout, positions]);

  const ringRadii = useMemo(() => {
    const set = new Set();
    for (const n of nodes) {
      if (tierOf(n) === 'core') continue;
      const p = layout.get(n.id);
      if (p) set.add(Math.round(Math.hypot(p[0], p[2]) * 10) / 10);
    }
    return Array.from(set).sort((a, b) => a - b).slice(0, 8);
  }, [nodes, layout]);

  // Selection focus: the selected node + its direct peers stay bright.
  const related = useMemo(() => {
    if (!selectedId) return null;
    const set = new Set([selectedId]);
    for (const e of edges) {
      if (e.source === selectedId) set.add(e.target);
      if (e.target === selectedId) set.add(e.source);
    }
    return set;
  }, [selectedId, edges]);

  const [bursts, setBursts] = useState([]);
  const activeBursts = useRef(0);
  const burstSeq = useRef(0);
  const spawnBurst = useCallback(
    (node) => {
      const p = positions.get(node.id);
      if (!p) return;
      burstSeq.current += 1;
      activeBursts.current += 1;
      const id = `${node.id}#${burstSeq.current}`;
      setBursts((prev) => [...prev, { id, position: [p.x, p.y, p.z], color: palette.status[node.status] || palette.status.critical, nodeRadius: nodeSize(node) }]);
    },
    [positions, palette],
  );
  const removeBurst = useCallback((id) => {
    activeBursts.current = Math.max(0, activeBursts.current - 1);
    setBursts((prev) => prev.filter((b) => b.id !== id));
  }, []);

  return (
    <>
      <ambientLight intensity={0.35} color="#dfe8ff" />
      <pointLight position={[0, 12, 0]} intensity={0.9} color={palette.light} distance={60} decay={1.2} />
      <pointLight position={[-12, 6, -10]} intensity={0.4} color={palette.accent2} distance={50} decay={1.2} />
      <pointLight position={[12, 5, 12]} intensity={0.3} color={palette.accent} distance={50} decay={1.2} />
      <fog attach="fog" args={[palette.bg, Math.max(18, radius * 1.6), Math.max(55, radius * 5)]} />

      <gridHelper args={[80, 40, palette.gridMajor, palette.gridMinor]} position={[0, -2.6, 0]} material-opacity={0.22} material-transparent />
      <RingGuides radii={ringRadii} color={palette.ringGuide} />
      <AmbientParticles count={compact ? 40 : 80} color={palette.particles} spread={Math.max(26, radius * 2.6)} reducedMotion={reducedMotion} />

      <LayoutAnimator positions={positions} reducedMotion={reducedMotion} />

      {edges.map((e) => (
        <ConnectionLine
          key={e.id}
          edge={e}
          positions={positions}
          palette={palette}
          reducedMotion={reducedMotion}
          dimmed={Boolean(selectedId) && e.source !== selectedId && e.target !== selectedId}
          highlighted={Boolean(selectedId) && (e.source === selectedId || e.target === selectedId)}
        />
      ))}

      {nodes.map((n) => (
        <NetworkNode
          key={n.id}
          node={n}
          positions={positions}
          palette={palette}
          selected={n.id === selectedId}
          hovered={n.id === hoveredId}
          dimmed={Boolean(related) && !related.has(n.id)}
          reducedMotion={reducedMotion}
          onSelect={onSelect}
          onHover={onHover}
        />
      ))}

      <LabelProjector positions={positions} registry={labelRegistry} />

      <PulseController nodes={nodes} positions={positions} reducedMotion={reducedMotion} onSpawn={spawnBurst} activeBursts={activeBursts} />
      {bursts.map((b) => (
        <ShockwaveRing key={b.id} position={b.position} color={b.color} nodeRadius={b.nodeRadius} reducedMotion={reducedMotion} onComplete={() => removeBurst(b.id)} />
      ))}

      <OrbitControls
        makeDefault
        enableDamping
        dampingFactor={0.08}
        minDistance={4}
        maxDistance={Math.max(40, radius * 6)}
        maxPolarAngle={Math.PI * 0.47}
        autoRotate={autoRotate && !reducedMotion}
        autoRotateSpeed={0.45}
      />
      <CameraRig resetToken={resetToken} radius={radius} reducedMotion={reducedMotion} />
    </>
  );
}

/**
 * Root 3D scene: the network topology. Props:
 *  topology {nodes, edges}, selectedId, hoveredId, onSelect(id|null), onHover(id|null),
 *  autoRotate, reducedMotion, theme ('navy'|'classic'), compact, resetToken, labelRegistry (DOM labels to position).
 */
export default function NetworkGraph({ topology, theme = 'navy', onPointerMissed, ...rest }) {
  const palette = useMemo(() => scenePalette(theme), [theme]);
  const initialRadius = useMemo(() => layoutRadius(computeTopologyLayout(topology ? topology.nodes : [])), []); // eslint-disable-line react-hooks/exhaustive-deps
  const camera = useMemo(() => ({ position: cameraPositionFor(initialRadius), fov: 50, near: 0.1, far: 400 }), [initialRadius]);

  return (
    <Canvas
      dpr={[1, 1.5]}
      camera={camera}
      gl={{ antialias: true, alpha: false, powerPreference: 'high-performance' }}
      onCreated={({ gl }) => {
        gl.toneMapping = THREE.ACESFilmicToneMapping;
        gl.toneMappingExposure = 1.15;
      }}
      onPointerMissed={onPointerMissed}
      style={{ background: palette.bg }}
    >
      <color attach="background" args={[palette.bg]} />
      <SceneContents topology={topology} palette={palette} {...rest} />
    </Canvas>
  );
}
