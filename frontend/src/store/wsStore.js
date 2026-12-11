/**
 * App-wide singleton WebSocket store + React hooks.
 */
import { useSyncExternalStore } from 'react';
import { createWsManager } from './wsManager';
import { wsUrl } from '../lib/backendUrl';

export const wsManager = createWsManager({ getUrl: () => wsUrl() });

if (import.meta.hot) {
  // Vite HMR re-executes this module; close the old socket so dev never holds duplicates.
  import.meta.hot.dispose(() => wsManager.stop());
}

/** Select a slice of the WebSocket state (selector must return a stable reference). */
export function useWs(selector) {
  return useSyncExternalStore(
    wsManager.subscribe,
    () => selector(wsManager.getState()),
    () => selector(wsManager.getState()),
  );
}

export const useConnection = () => useWs((s) => s.connection);
export const useMonitoringStatus = () => useWs((s) => s.status);
export const useAlerts = () => useWs((s) => s.alerts);
export const usePackets = () => useWs((s) => s.packets);
export const useStats = (mode) => useWs((s) => (mode ? s.stats[mode] : null));
export const useSeries = (mode) => useWs((s) => (mode ? s.series[mode] : EMPTY_ARRAY));
export const useTopology = (mode) => useWs((s) => (mode ? s.topology[mode] : null));
export const useResetVersion = () => useWs((s) => s.resetVersion);
export const useAlertVersion = () => useWs((s) => s.alertVersion);

const EMPTY_ARRAY = [];

/** "IDLE" | "LIVE" | "SIMULATION" or null when unknown (no snapshot yet). */
export const useSystemState = () => useWs((s) => (s.status ? s.status.state : null));
