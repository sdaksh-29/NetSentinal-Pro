import { useMemo } from 'react';
import { activeModeOf } from '../lib/systemStatus';
import { useAlerts, useMonitoringStatus } from '../store/wsStore';

/** The mode currently producing data ("LIVE" | "SIMULATION" | null). */
export function useActiveMode() {
  const status = useMonitoringStatus();
  return activeModeOf(status);
}

/** Alerts from the live feed, optionally restricted to one mode (newest first). */
export function useModeAlerts(mode) {
  const alerts = useAlerts();
  return useMemo(() => (mode && mode !== 'ALL' ? alerts.filter((a) => a.mode === mode) : alerts), [alerts, mode]);
}
