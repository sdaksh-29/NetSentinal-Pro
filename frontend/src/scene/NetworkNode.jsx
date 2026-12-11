import { useLayoutEffect, useMemo, useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';
import { hashString, nodeSize, sharedGeometry } from './sceneUtils';

const EMISSIVE = { normal: 0.35, suspicious: 0.75, high: 1.0, critical: 1.35, inactive: 0.06 };
const GLOW = { normal: 0.035, suspicious: 0.1, high: 0.17, critical: 0.22, inactive: 0.01 };
const GLOW_SCALE = { normal: 2.1, suspicious: 2.6, high: 2.8, critical: 3.0, inactive: 1.8 };

/**
 * One network device. Shape by device type, colour by status (smoothly lerped),
 * pulsing glow for suspicious nodes, dashed halo for external hosts,
 * selection/hover ring. (Labels and the hover tooltip live in a DOM overlay —
 * see NodeLabel.jsx.)
 */
export default function NetworkNode({
  node,
  positions,
  palette,
  selected = false,
  hovered = false,
  dimmed = false,
  reducedMotion = false,
  onSelect,
  onHover,
}) {
  const groupRef = useRef(null);
  const coreRef = useRef(null);
  const matRef = useRef(null);
  const glowMatRef = useRef(null);
  const haloRef = useRef(null);
  const selRef = useRef(null);

  const seed = useMemo(() => hashString(node.id), [node.id]);
  const phase = (seed % 628) / 100;
  const bobSpeed = 0.35 + (seed % 7) * 0.03;
  const rotSpeed = 0.15 + (seed % 5) * 0.04;

  const type = ['router', 'gateway', 'server', 'client', 'unknown'].includes(node.device_type) ? node.device_type : 'unknown';
  const status = node.status || 'normal';
  const size = nodeSize(node);
  const external = node.is_internal === false;

  const targetColor = useMemo(() => new THREE.Color(palette.status[status] || palette.status.normal), [palette, status]);
  const currentColor = useRef(null);
  if (currentColor.current === null) currentColor.current = targetColor.clone();
  const emissive = useRef(EMISSIVE[status] ?? 0.35);
  const opacity = useRef(1);

  useLayoutEffect(() => {
    if (haloRef.current) haloRef.current.computeLineDistances();
  }, [external]);

  useFrame((state, delta) => {
    const g = groupRef.current;
    const p = positions.get(node.id);
    if (!g || !p) return;
    const t = state.clock.elapsedTime;
    const bob = reducedMotion ? 0 : Math.sin(t * bobSpeed + phase) * 0.1;
    g.position.set(p.x, p.y + bob, p.z);

    const k = reducedMotion ? 1 : 1 - Math.pow(0.002, delta);
    currentColor.current.lerp(targetColor, k);
    emissive.current = THREE.MathUtils.lerp(emissive.current, EMISSIVE[status] ?? 0.35, k);
    opacity.current = THREE.MathUtils.lerp(opacity.current, dimmed ? 0.14 : 1, reducedMotion ? 1 : 1 - Math.pow(0.0005, delta));

    const m = matRef.current;
    if (m) {
      m.color.copy(currentColor.current);
      m.emissive.copy(currentColor.current);
      m.emissiveIntensity = emissive.current;
      m.opacity = opacity.current;
    }
    if (coreRef.current && !reducedMotion) {
      coreRef.current.rotation.y += rotSpeed * delta;
      if (type === 'router' || type === 'unknown' || type === 'client') coreRef.current.rotation.x += rotSpeed * 0.3 * delta;
    }
    const gm = glowMatRef.current;
    if (gm) {
      gm.color.copy(currentColor.current);
      let o = GLOW[status] ?? 0.06;
      if (status === 'suspicious' && !reducedMotion) o = 0.05 + 0.13 * (0.5 + 0.5 * Math.sin(t * 3.2 + phase));
      if ((status === 'high' || status === 'critical') && !reducedMotion) o *= 0.85 + 0.15 * Math.sin(t * 4 + phase);
      gm.opacity = o * opacity.current;
    }
    if (haloRef.current) {
      if (!reducedMotion) haloRef.current.rotation.y += 0.3 * delta;
      haloRef.current.material.opacity = 0.55 * opacity.current;
    }
    if (selRef.current && !reducedMotion) selRef.current.rotation.z += 0.7 * delta;
  });

  const color = palette.status[status] || palette.status.normal;

  return (
    <group ref={groupRef}>
      {/* glow */}
      <mesh geometry={sharedGeometry('glow')} scale={size * (GLOW_SCALE[status] ?? 2.1)} raycast={() => null}>
        <meshBasicMaterial ref={glowMatRef} color={color} transparent opacity={GLOW[status] ?? 0.06} depthWrite={false} />
      </mesh>

      {/* core shape */}
      <mesh ref={coreRef} geometry={sharedGeometry(type)} scale={size} raycast={() => null}>
        <meshStandardMaterial
          ref={matRef}
          color={color}
          emissive={color}
          emissiveIntensity={EMISSIVE[status] ?? 0.35}
          roughness={0.35}
          metalness={0.55}
          wireframe={type === 'unknown'}
          transparent
          flatShading={type === 'router' || type === 'gateway'}
        />
      </mesh>

      {/* dashed halo for external hosts */}
      {external && (
        <lineLoop ref={haloRef} geometry={sharedGeometry('halo')} scale={size * 2.1} raycast={() => null}>
          <lineDashedMaterial color={palette.accent2} dashSize={0.16} gapSize={0.12} transparent opacity={0.55} depthWrite={false} />
        </lineLoop>
      )}

      {/* selection / hover ring */}
      {(selected || hovered) && (
        <mesh ref={selRef} geometry={sharedGeometry('selection')} scale={size * (selected ? 2.4 : 2.1)} rotation={[-Math.PI / 2, 0, 0]} raycast={() => null}>
          <meshBasicMaterial color={palette.accent} transparent opacity={selected ? 0.95 : 0.5} side={THREE.DoubleSide} depthWrite={false} />
        </mesh>
      )}

      {/* generous invisible hit target for pointer events */}
      <mesh
        geometry={sharedGeometry('hit')}
        scale={Math.max(size * 1.9, 0.55)}
        onPointerOver={(e) => {
          e.stopPropagation();
          onHover?.(node.id);
          document.body.style.cursor = 'pointer';
        }}
        onPointerOut={() => {
          onHover?.(null, node.id);
          document.body.style.cursor = '';
        }}
        onClick={(e) => {
          e.stopPropagation();
          if (e.delta > 6) return; // ignore orbit drags
          onSelect?.(node.id);
        }}
      >
        <meshBasicMaterial transparent opacity={0} depthWrite={false} colorWrite={false} />
      </mesh>
    </group>
  );
}
