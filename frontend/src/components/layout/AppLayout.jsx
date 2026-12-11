import { Suspense, useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import StatusBar from '../StatusBar';
import ScanlineOverlay from '../ScanlineOverlay';
import { Toaster } from '../ui/Toaster';
import { Spinner } from '../ui/Button';
import { useUi } from '../../store/settingsStore';
import { useReducedMotion } from '../../hooks/useReducedMotion';

const COLLAPSE_KEY = 'netsentinel.sidebarCollapsed';
const NARROW_QUERY = '(max-width: 1279px)';

function useMediaQuery(query) {
  const [matches, setMatches] = useState(() => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia(query).matches : false));
  useEffect(() => {
    const mq = window.matchMedia(query);
    const handler = (e) => setMatches(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [query]);
  return matches;
}

export function PageLoader() {
  return (
    <div className="grid h-full min-h-[300px] place-items-center">
      <Spinner size={20} label="Loading page" />
    </div>
  );
}

/** App shell: sidebar + top bar + routed page, theme and reduced-motion wiring. */
export default function AppLayout() {
  const ui = useUi();
  const reduced = useReducedMotion();
  const narrow = useMediaQuery(NARROW_QUERY);
  const location = useLocation();
  const [manualCollapsed, setManualCollapsed] = useState(() => {
    try {
      return window.localStorage.getItem(COLLAPSE_KEY) === '1';
    } catch {
      return false;
    }
  });
  const [overlayOpen, setOverlayOpen] = useState(false);
  const [lastPath, setLastPath] = useState(location.pathname);

  // Close the overlay navigation after a route change.
  if (lastPath !== location.pathname) {
    setLastPath(location.pathname);
    if (overlayOpen) setOverlayOpen(false);
  }

  useEffect(() => {
    document.documentElement.dataset.theme = ui.theme === 'classic' ? 'classic' : 'navy';
  }, [ui.theme]);

  useEffect(() => {
    document.documentElement.dataset.reducedMotion = reduced ? 'true' : 'false';
  }, [reduced]);

  function toggle() {
    if (narrow) {
      setOverlayOpen((v) => !v);
      return;
    }
    setManualCollapsed((v) => {
      const next = !v;
      try {
        window.localStorage.setItem(COLLAPSE_KEY, next ? '1' : '0');
      } catch {
        /* ignore */
      }
      return next;
    });
  }

  const railCollapsed = narrow ? true : manualCollapsed;
  const sidebarCollapsed = narrow ? !overlayOpen : manualCollapsed;

  return (
    <div className="flex h-full bg-app text-fg">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-[100] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-white"
      >
        Skip to content
      </a>
      <div className="relative h-full flex-none" style={{ width: railCollapsed ? 'var(--ns-sidebar-w-collapsed)' : 'var(--ns-sidebar-w)' }}>
        <div className={overlayOpen ? 'absolute inset-y-0 left-0 z-50 h-full' : 'h-full'}>
          <Sidebar collapsed={sidebarCollapsed} onToggle={toggle} overlay={overlayOpen} />
        </div>
      </div>
      {overlayOpen && <div className="fade-in fixed inset-0 z-40 bg-black/45" onClick={() => setOverlayOpen(false)} aria-hidden="true" />}

      <div className="flex min-w-0 flex-1 flex-col">
        <StatusBar />
        <main id="main" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto outline-none">
          <Suspense fallback={<PageLoader />}>
            <Outlet />
          </Suspense>
        </main>
      </div>

      <Toaster />
      {ui.theme === 'classic' && <ScanlineOverlay />}
    </div>
  );
}
