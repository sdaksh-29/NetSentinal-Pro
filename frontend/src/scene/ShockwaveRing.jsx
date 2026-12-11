import { useEffect, useRef } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';
import { sharedGeometry } from './sceneUtils';

/**
 * A single expanding ring within the shockwave burst. Starts after `delay`
 * seconds, expands from nodeRadius to ~4.5× with an ease-out opacity fade and
 * additive blending.
 */
function ShockwaveRingLayer({ position, color, delay, duration, nodeRadius, onComplete }) {
  const meshRef = useRef(null);
  const matRef = useRef(null);
  const elapsed = useRef(0);
  const done = useRef(false);

  useFrame((_, delta) => {
    if (done.current) return;
    elapsed.current += delta;
    const active = elapsed.current - delay;
    if (active < 0) return;
    const t = Math.min(active / duration, 1);
    const eased = 1 - Math.pow(1 - t, 3);
    if (meshRef.current) {
      meshRef.current.visible = true;
      meshRef.current.scale.setScalar(nodeRadius + eased * nodeRadius * 3.5);
    }
    if (matRef.current) matRef.current.opacity = (1 - eased) * 0.85;
    if (t >= 1) {
      done.current = true;
      if (meshRef.current) meshRef.current.visible = false;
      onComplete?.();
    }
  });

  return (
    <mesh ref={meshRef} position={position} rotation={[-Math.PI / 2, 0, 0]} geometry={sharedGeometry('shockring')} visible={false} raycast={() => null}>
      <meshBasicMaterial
        ref={matRef}
        color={color}
        transparent
        opacity={0}
        side={THREE.DoubleSide}
        depthWrite={false}
        blending={THREE.AdditiveBlending}
      />
    </mesh>
  );
}

// 3 rings staggered by 150 ms, each lasting 0.9 s.
const RING_CONFIGS = [
  { delay: 0, duration: 0.9 },
  { delay: 0.15, duration: 0.9 },
  { delay: 0.3, duration: 0.9 },
];

/**
 * Multi-ring expanding shockwave burst (high/critical nodes only).
 * Fixed: completion is signalled from an effect / the frame loop — never during render.
 */
export default function ShockwaveRing({ position, color = '#EF4444', nodeRadius = 0.25, onComplete, reducedMotion = false }) {
  const completed = useRef(0);
  const onCompleteRef = useRef(onComplete);

  useEffect(() => {
    onCompleteRef.current = onComplete;
  });

  useEffect(() => {
    if (reducedMotion) onCompleteRef.current?.();
  }, [reducedMotion]);

  if (reducedMotion) return null;

  const handleLayerComplete = () => {
    completed.current += 1;
    if (completed.current === RING_CONFIGS.length) onCompleteRef.current?.();
  };

  return (
    <>
      {RING_CONFIGS.map((cfg, i) => (
        <ShockwaveRingLayer
          key={i}
          position={position}
          color={color}
          delay={cfg.delay}
          duration={cfg.duration}
          nodeRadius={nodeRadius}
          onComplete={handleLayerComplete}
        />
      ))}
    </>
  );
}
