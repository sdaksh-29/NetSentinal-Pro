import { useMemo, useRef, useState } from 'react';
import { useFrame } from '@react-three/fiber';
import * as THREE from 'three';
import { hashString, sharedGeometry } from './sceneUtils';

/**
 * Connection between two nodes with a travelling packet pulse (preserved from
 * the original NetSentinel). Colour follows edge.status, inactive edges are
 * dimmed, and the pulse speed/size scale with recent activity. Endpoints follow
 * the animated node positions; the 2-vertex buffer is allocated once and only
 * its values are updated per frame.
 */
export default function ConnectionLine({ edge, positions, palette, dimmed = false, highlighted = false, reducedMotion = false }) {
  const lineRef = useRef(null);
  const pulseRef = useRef(null);
  const progress = useRef((hashString(edge.id) % 1000) / 1000);
  const [vertexBuffer] = useState(() => new Float32Array(6));

  const status = edge.active ? edge.status || 'normal' : 'inactive';
  const color = status === 'normal' ? palette.edgeNormal : status === 'inactive' ? palette.edgeInactive : palette.status[status] || palette.edgeNormal;
  const targetColor = useMemo(() => new THREE.Color(color), [color]);
  const currentColor = useRef(null);

  const activity = Math.max(0, Math.min(1, edge.activity || 0));
  const alertEdge = status !== 'normal' && status !== 'inactive';
  const baseOpacity = status === 'inactive' ? 0.1 : alertEdge ? 0.7 : 0.28 + activity * 0.2;
  const pulseOn = Boolean(edge.active) && activity > 0 && !reducedMotion;
  const speed = 0.22 + activity * 0.85;
  const pulseSize = 0.035 + activity * 0.045 + (alertEdge ? 0.025 : 0);

  useFrame((_, delta) => {
    const a = positions.get(edge.source);
    const b = positions.get(edge.target);
    const line = lineRef.current;
    if (!line || !a || !b) return;
    const attr = line.geometry.attributes.position;
    attr.setXYZ(0, a.x, a.y, a.z);
    attr.setXYZ(1, b.x, b.y, b.z);
    attr.needsUpdate = true;

    if (currentColor.current === null) currentColor.current = targetColor.clone();
    const k = reducedMotion ? 1 : 1 - Math.pow(0.01, delta);
    currentColor.current.lerp(targetColor, k);
    line.material.color.copy(currentColor.current);
    line.material.opacity = dimmed ? 0.035 : highlighted ? Math.min(1, baseOpacity + 0.35) : baseOpacity;

    const pulse = pulseRef.current;
    if (pulse) {
      pulse.visible = pulseOn && !dimmed;
      if (pulse.visible) {
        progress.current = (progress.current + speed * delta) % 1;
        pulse.position.lerpVectors(a, b, progress.current);
        pulse.material.color.copy(currentColor.current);
      }
    }
  });

  return (
    <group>
      <line ref={lineRef} frustumCulled={false} raycast={() => null}>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" args={[vertexBuffer, 3]} />
        </bufferGeometry>
        <lineBasicMaterial color={color} transparent opacity={baseOpacity} depthWrite={false} />
      </line>
      <mesh ref={pulseRef} geometry={sharedGeometry('pulse')} scale={pulseSize} visible={false} frustumCulled={false} raycast={() => null}>
        <meshBasicMaterial color={color} transparent opacity={0.95} depthWrite={false} />
      </mesh>
    </group>
  );
}
