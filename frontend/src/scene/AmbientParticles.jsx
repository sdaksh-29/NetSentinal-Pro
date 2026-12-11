import { useMemo, useRef } from 'react';
import { useFrame } from '@react-three/fiber';

/**
 * Ambient floating particles (sparse, slow drift) for atmosphere.
 * Upgraded: reduced default count, nothing rendered with reduced motion, and the
 * position attribute uses the R3F v9 `args={[array, itemSize]}` form.
 */
export default function AmbientParticles({ count = 80, color = '#5B8DEF', spread = 26, reducedMotion = false }) {
  const pointsRef = useRef(null);

  const { positions, speeds } = useMemo(() => {
    const pos = new Float32Array(count * 3);
    const spd = new Float32Array(count);
    // Deterministic pseudo-random sequence (LCG) keeps renders pure and repeatable.
    let s = 1234567;
    const rand = () => {
      s = (s * 1664525 + 1013904223) % 4294967296;
      return s / 4294967296;
    };
    for (let i = 0; i < count; i += 1) {
      pos[i * 3] = (rand() - 0.5) * spread;
      pos[i * 3 + 1] = (rand() - 0.5) * spread * 0.5;
      pos[i * 3 + 2] = (rand() - 0.5) * spread;
      spd[i] = 0.02 + rand() * 0.04;
    }
    return { positions: pos, speeds: spd };
  }, [count, spread]);

  useFrame((state) => {
    const pts = pointsRef.current;
    if (!pts) return;
    const attr = pts.geometry.attributes.position;
    const arr = attr.array;
    const t = state.clock.elapsedTime;
    const top = spread * 0.25;
    for (let i = 0; i < count; i += 1) {
      arr[i * 3 + 1] += speeds[i] * 0.02;
      if (arr[i * 3 + 1] > top) arr[i * 3 + 1] = -top;
      arr[i * 3] += Math.sin(t * 0.1 + i) * 0.001;
    }
    attr.needsUpdate = true;
  });

  if (reducedMotion || count <= 0) return null;

  return (
    <points ref={pointsRef} frustumCulled={false} raycast={() => null}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[positions, 3]} />
      </bufferGeometry>
      <pointsMaterial color={color} size={0.045} transparent opacity={0.35} depthWrite={false} sizeAttenuation />
    </points>
  );
}
