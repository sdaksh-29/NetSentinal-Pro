/**
 * Pure derivations for the top-bar status pill, the monitoring-mode badge and
 * the System Health panel. A service is only ever reported green when it is
 * actually reachable / connected.
 */

/** "LIVE" | "SIMULATION" | null — the mode that is currently producing data. */
export function activeModeOf(status) {
  if (status && status.live && status.live.active === true) return 'LIVE';
  if (status && status.simulation && status.simulation.active === true) return 'SIMULATION';
  return null;
}

/**
 * @param {{status: 'loading'|'ok'|'error', data: object|null}} health
 * @param {'connecting'|'connected'|'disconnected'} connection
 */
export function deriveSystemStatus(health, connection) {
  if (!health || (health.status === 'loading' && !health.data)) {
    return { level: 'unknown', label: 'Checking…', reasons: ['Waiting for the first health check'] };
  }
  if (health.status === 'error') {
    return { level: 'down', label: 'Backend offline', reasons: [health.error ? health.error.message : 'Health check failed'] };
  }
  const reasons = [];
  const d = health.data || {};
  if (d.status && d.status !== 'ok') reasons.push('Backend reports a degraded state');
  if (d.database && d.database.status !== 'ok') reasons.push(`Database: ${d.database.message || d.database.status}`);
  if (connection !== 'connected') reasons.push(connection === 'connecting' ? 'Real-time connection is (re)connecting' : 'Real-time connection lost');
  if (reasons.length > 0) return { level: 'degraded', label: 'Degraded', reasons };
  return { level: 'ok', label: 'Operational', reasons: [] };
}

/**
 * Monitoring mode for the persistent badge. LIVE is shown only when
 * `status.live.active` is true on a connected real-time channel.
 */
export function deriveMonitoringMode(status, connection) {
  if (connection !== 'connected' || !status) {
    return { mode: 'UNKNOWN', label: 'Mode unknown', detail: connection === 'connected' ? 'Waiting for status' : 'Real-time connection unavailable' };
  }
  if (status.live && status.live.active === true) {
    return { mode: 'LIVE', label: 'LIVE', detail: `Capturing on ${status.live.interface || 'interface'}` };
  }
  if (status.simulation && status.simulation.active === true) {
    const name = status.simulation.scenario_name || status.simulation.scenario;
    return { mode: 'SIMULATION', label: 'SIMULATION', detail: name ? `Scenario: ${name}` : 'Synthetic traffic' };
  }
  return { mode: 'IDLE', label: 'IDLE', detail: 'No capture or simulation running' };
}

/** Packet-capture capability row of the System Health panel. */
export function deriveCaptureHealth(health, status) {
  if (!health || health.status !== 'ok' || !health.data) {
    return { level: 'unknown', label: 'Unknown', detail: 'Backend unreachable' };
  }
  if (status && status.live && status.live.active) {
    return { level: 'ok', label: 'Capturing', detail: `Active on ${status.live.interface || 'interface'}` };
  }
  const cap = health.data.capture || {};
  if (cap.available) return { level: 'idle', label: 'Available (idle)', detail: 'Ready — start it from Live Network' };
  return { level: 'down', label: 'Unavailable', detail: cap.reason || 'Packet capture is not available on this host' };
}

/** Database row of the System Health panel. */
export function deriveDatabaseHealth(health) {
  if (!health || health.status !== 'ok' || !health.data) {
    return { level: 'unknown', label: 'Unknown', detail: 'Backend unreachable' };
  }
  const db = health.data.database || {};
  if (db.status === 'ok') return { level: 'ok', label: 'OK', detail: db.path || 'SQLite' };
  return { level: 'down', label: db.status ? String(db.status).toUpperCase() : 'Error', detail: db.message || 'Database problem' };
}
