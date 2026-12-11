import { useEffect, useState } from 'react';
import { useUi } from '../store/settingsStore';

function systemPrefersReducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)').matches : false;
}

/** True when the OS asks for reduced motion OR the operator enabled it in Settings → Appearance. */
export function useReducedMotion() {
  const ui = useUi();
  const [system, setSystem] = useState(systemPrefersReducedMotion);

  useEffect(() => {
    if (!window.matchMedia) return undefined;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const handler = (e) => setSystem(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  return system || Boolean(ui.reduced_motion);
}
