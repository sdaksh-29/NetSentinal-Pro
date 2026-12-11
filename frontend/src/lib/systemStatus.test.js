import { describe, expect, it } from 'vitest';
import { deriveCaptureHealth, deriveDatabaseHealth, deriveMonitoringMode, deriveSystemStatus } from './systemStatus';

const okHealth = {
  status: 'ok',
  data: { status: 'ok', database: { status: 'ok', path: 'data/netsentinel.db' }, capture: { available: false, reason: 'Needs Npcap' } },
};

describe('deriveSystemStatus', () => {
  it('is never green when the backend health check fails', () => {
    const s = deriveSystemStatus({ status: 'error', data: okHealth.data, error: new Error('down') }, 'connected');
    expect(s.level).toBe('down');
    expect(s.label).toBe('Backend offline');
  });

  it('is degraded when the WebSocket is not connected', () => {
    expect(deriveSystemStatus(okHealth, 'disconnected').level).toBe('degraded');
    expect(deriveSystemStatus(okHealth, 'connecting').level).toBe('degraded');
  });

  it('is degraded when the database is not ok', () => {
    const h = { status: 'ok', data: { ...okHealth.data, database: { status: 'error', message: 'locked' } } };
    expect(deriveSystemStatus(h, 'connected').reasons.join()).toContain('locked');
  });

  it('is operational only when health is ok and WebSocket connected', () => {
    expect(deriveSystemStatus(okHealth, 'connected')).toEqual({ level: 'ok', label: 'Operational', reasons: [] });
    expect(deriveSystemStatus({ status: 'loading', data: null }, 'connected').level).toBe('unknown');
  });
});

describe('deriveMonitoringMode', () => {
  it('shows LIVE only when live.active is true', () => {
    expect(deriveMonitoringMode({ state: 'LIVE', live: { active: false } }, 'connected').mode).toBe('IDLE');
    expect(deriveMonitoringMode({ state: 'LIVE', live: { active: true, interface: 'Wi-Fi' } }, 'connected')).toMatchObject({
      mode: 'LIVE',
      detail: 'Capturing on Wi-Fi',
    });
  });

  it('never claims a mode without a live connection', () => {
    expect(deriveMonitoringMode({ state: 'LIVE', live: { active: true } }, 'disconnected').mode).toBe('UNKNOWN');
    expect(deriveMonitoringMode(null, 'connected').mode).toBe('UNKNOWN');
  });

  it('shows the running scenario in simulation mode', () => {
    const m = deriveMonitoringMode({ state: 'SIMULATION', live: { active: false }, simulation: { active: true, scenario_name: 'Port scan pattern' } }, 'connected');
    expect(m.mode).toBe('SIMULATION');
    expect(m.detail).toContain('Port scan pattern');
  });
});

describe('capture and database health', () => {
  it('reports capture capability honestly', () => {
    expect(deriveCaptureHealth(okHealth, { live: { active: false } })).toMatchObject({ level: 'down', detail: 'Needs Npcap' });
    const avail = { status: 'ok', data: { ...okHealth.data, capture: { available: true } } };
    expect(deriveCaptureHealth(avail, null).level).toBe('idle');
    expect(deriveCaptureHealth(avail, { live: { active: true, interface: 'eth0' } }).level).toBe('ok');
    expect(deriveCaptureHealth({ status: 'error' }, null).level).toBe('unknown');
  });

  it('reports database health', () => {
    expect(deriveDatabaseHealth(okHealth).level).toBe('ok');
    expect(deriveDatabaseHealth({ status: 'error', data: okHealth.data }).level).toBe('unknown');
    expect(deriveDatabaseHealth({ status: 'ok', data: { database: { status: 'error', message: 'disk full' } } })).toMatchObject({ level: 'down', detail: 'disk full' });
  });
});
