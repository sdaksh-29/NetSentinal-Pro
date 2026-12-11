import { describe, expect, it } from 'vitest';
import {
  LIMITS,
  annotateTopology,
  appendSeriesPoint,
  createInitialState,
  mergeAlerts,
  reduceConnection,
  reduceMessage,
} from './wsReducer';

const iso = (sec) => new Date(Date.UTC(2026, 10, 22, 13, 0, sec)).toISOString();

function alert(id, overrides = {}) {
  return {
    id,
    mode: 'SIMULATION',
    threat_type: 'PORT_SCAN',
    severity: 'HIGH',
    risk_score: 70,
    status: 'OPEN',
    occurrences: 1,
    source_ip: '10.0.0.66',
    destination_ip: '192.168.1.10',
    detected_at: iso(id),
    ...overrides,
  };
}

function packet(n, mode = 'LIVE') {
  return { id: `${mode[0]}-${n}`, mode, ts: iso(n), protocol: 'TCP', src_ip: '192.168.1.7', dst_ip: '1.1.1.1', size: 60 };
}

function snapshot(seq = 10, overrides = {}) {
  return {
    type: 'snapshot',
    seq,
    ts: iso(0),
    data: {
      status: { state: 'SIMULATION', live: { active: false }, simulation: { active: true } },
      stats: {
        LIVE: null,
        SIMULATION: { mode: 'SIMULATION', session_id: 3, packets_total: 100, series: [{ t: iso(1), packets: 5 }, { t: iso(2), packets: 7 }] },
      },
      topology: {
        LIVE: { mode: 'LIVE', nodes: [], edges: [] },
        SIMULATION: {
          mode: 'SIMULATION',
          nodes: [{ id: 'a', ip: 'a' }, { id: 'b', ip: 'b' }],
          edges: [{ id: 'a>b', source: 'a', target: 'b', packets: 10, active: true, status: 'normal' }],
        },
      },
      recent_alerts: [alert(1), alert(2)],
      recent_packets: [packet(1), packet(2)],
      server: { version: '2.0.0', started_at: iso(0), uptime_seconds: 10 },
      ...overrides,
    },
  };
}

const connected = () => reduceConnection(createInitialState(), { type: 'open' }, 1000);

describe('reduceMessage — snapshot', () => {
  it('fully resyncs state from a snapshot', () => {
    let s = connected();
    s = reduceMessage(s, { type: 'alert', seq: 1, data: alert(99) });
    s = reduceMessage(s, snapshot(10), 5000);
    expect(s.synced).toBe(true);
    expect(s.everSynced).toBe(true);
    expect(s.lastSeq).toBe(10);
    expect(s.status.state).toBe('SIMULATION');
    // alerts replaced by the snapshot list (alert 99 dropped), newest first
    expect(s.alerts.map((a) => a.id)).toEqual([2, 1]);
    expect(s.packets.map((p) => p.id)).toEqual(['L-2', 'L-1']);
    expect(s.series.SIMULATION).toHaveLength(2);
    expect(s.stats.SIMULATION.series).toBeUndefined();
    expect(s.stats.LIVE).toBeNull();
    expect(s.topology.SIMULATION.nodes).toHaveLength(2);
    expect(s.server.receivedAt).toBe(5000);
  });

  it('ignores a snapshot without data', () => {
    const s = connected();
    expect(reduceMessage(s, { type: 'snapshot', seq: 1 })).toBe(s);
  });
});

describe('reduceMessage — alerts', () => {
  it('de-duplicates alerts by id and alert_update replaces the stored alert', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'alert', seq: 2, data: alert(3) });
    s = reduceMessage(s, { type: 'alert', seq: 3, data: alert(3) }); // duplicate delivery
    expect(s.alerts.filter((a) => a.id === 3)).toHaveLength(1);
    s = reduceMessage(s, { type: 'alert_update', seq: 4, data: alert(3, { status: 'ACKNOWLEDGED', occurrences: 4, severity: 'CRITICAL' }) });
    const updated = s.alerts.find((a) => a.id === 3);
    expect(updated.status).toBe('ACKNOWLEDGED');
    expect(updated.occurrences).toBe(4);
    expect(updated.severity).toBe('CRITICAL');
    expect(s.alerts.map((a) => a.id)).toEqual([3, 2, 1]);
  });

  it('caps the alert buffer', () => {
    const many = Array.from({ length: LIMITS.alerts + 50 }, (_, i) => alert(i + 1, { detected_at: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString() }));
    const merged = mergeAlerts([], many);
    expect(merged).toHaveLength(LIMITS.alerts);
    expect(merged[0].id).toBe(LIMITS.alerts + 50);
  });

  it('ignores alerts without an id', () => {
    const s = reduceMessage(connected(), snapshot(1));
    expect(reduceMessage(s, { type: 'alert', seq: 2, data: { severity: 'HIGH' } })).toBe(s);
    expect(reduceMessage(s, { type: 'alert', seq: 2, data: null })).toBe(s);
  });
});

describe('reduceMessage — robustness', () => {
  it('ignores unknown and malformed messages without changing state', () => {
    const s = reduceMessage(connected(), snapshot(1));
    expect(reduceMessage(s, { type: 'something_new', seq: 2, data: {} })).toBe(s);
    expect(reduceMessage(s, { seq: 2 })).toBe(s);
    expect(reduceMessage(s, null)).toBe(s);
    expect(reduceMessage(s, 'text')).toBe(s);
    expect(reduceMessage(s, { type: 'stats', seq: 2, data: { mode: 'BOGUS' } })).toBe(s);
    expect(reduceMessage(s, { type: 'topology', seq: 2, data: { mode: 'LIVE', nodes: 'x' } })).toBe(s);
    expect(reduceMessage(s, { type: 'packets', seq: 2, data: { items: null } })).toBe(s);
    expect(reduceMessage(s, { type: 'pong' })).toBe(s);
  });

  it('drops duplicate / out-of-order sequence numbers', () => {
    let s = reduceMessage(connected(), snapshot(5));
    s = reduceMessage(s, { type: 'alert', seq: 6, data: alert(10) });
    const before = s;
    expect(reduceMessage(s, { type: 'alert', seq: 6, data: alert(11) })).toBe(before);
    expect(reduceMessage(s, { type: 'alert', seq: 4, data: alert(12) })).toBe(before);
    s = reduceMessage(s, { type: 'alert', seq: 7, data: alert(13) });
    expect(s.alerts.some((a) => a.id === 13)).toBe(true);
  });

  it('accepts a lower seq after reconnect (server restart) because the snapshot resets it', () => {
    let s = reduceMessage(connected(), snapshot(500));
    s = reduceConnection(s, { type: 'closed', attempt: 1, nextRetryAt: 2000 });
    expect(s.connection).toBe('disconnected');
    s = reduceConnection(s, { type: 'open' });
    s = reduceMessage(s, snapshot(1));
    s = reduceMessage(s, { type: 'alert', seq: 2, data: alert(50) });
    expect(s.alerts[0].id).toBe(50);
  });
});

describe('reduceMessage — stats, packets, topology', () => {
  it('appends stats points per mode and keeps at most LIMITS.series points', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'stats', seq: 2, data: { mode: 'SIMULATION', session_id: 3, packets_total: 120, point: { t: iso(3), packets: 9 } } });
    expect(s.stats.SIMULATION.packets_total).toBe(120);
    expect(s.stats.SIMULATION.point).toBeUndefined();
    expect(s.series.SIMULATION.map((p) => p.packets)).toEqual([5, 7, 9]);
    expect(s.series.LIVE).toEqual([]);

    let series = [];
    for (let i = 0; i < LIMITS.series + 25; i += 1) series = appendSeriesPoint(series, { t: new Date(1e12 + i * 1000).toISOString(), packets: i });
    expect(series).toHaveLength(LIMITS.series);
    expect(series[series.length - 1].packets).toBe(LIMITS.series + 24);
  });

  it('ignores out-of-order series points and replaces same-timestamp points', () => {
    const base = [{ t: iso(5), packets: 1 }];
    expect(appendSeriesPoint(base, { t: iso(4), packets: 2 })).toBe(base);
    expect(appendSeriesPoint(base, { t: iso(5), packets: 3 })).toEqual([{ t: iso(5), packets: 3 }]);
  });

  it('resets the series when a new session starts', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'stats', seq: 2, data: { mode: 'SIMULATION', session_id: 4, point: { t: iso(9), packets: 1 } } });
    expect(s.series.SIMULATION).toHaveLength(1);
  });

  it('keeps a rolling, de-duplicated packet buffer (newest first)', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'packets', seq: 2, data: { mode: 'LIVE', items: [packet(2), packet(3)] } });
    expect(s.packets.map((p) => p.id)).toEqual(['L-3', 'L-2', 'L-1']);
    const items = Array.from({ length: 30 }, (_, i) => packet(100 + i));
    for (let k = 0; k < 10; k += 1) {
      s = reduceMessage(s, { type: 'packets', seq: 3 + k, data: { mode: 'LIVE', items: items.map((p) => ({ ...p, id: `${p.id}-${k}`, ts: new Date(Date.parse(p.ts) + k * 60000).toISOString() })) } });
    }
    expect(s.packets.length).toBe(LIMITS.packets);
  });

  it('stores topology per mode and annotates edge activity from packet deltas', () => {
    let s = reduceMessage(connected(), snapshot(1));
    expect(s.topology.SIMULATION.edges[0].activity).toBeGreaterThan(0);
    s = reduceMessage(s, {
      type: 'topology',
      seq: 2,
      data: {
        mode: 'SIMULATION',
        nodes: [{ id: 'a' }, { id: 'b' }],
        edges: [
          { id: 'a>b', source: 'a', target: 'b', packets: 1010, active: true },
          { id: 'a>zz', source: 'a', target: 'zz', packets: 5, active: true },
        ],
      },
    });
    const edges = s.topology.SIMULATION.edges;
    expect(edges).toHaveLength(1); // edge to unknown node dropped
    expect(edges[0].activity).toBeGreaterThan(0.9);
    expect(s.topology.LIVE.nodes).toEqual([]);
  });

  it('annotateTopology marks inactive edges with zero activity', () => {
    const t = annotateTopology(null, { mode: 'LIVE', nodes: [{ id: 'x' }, { id: 'y' }], edges: [{ source: 'x', target: 'y', packets: 3, active: false }] });
    expect(t.edges[0].activity).toBe(0);
    expect(t.edges[0].id).toBe('x>y');
  });

  it('adds device_new nodes to the topology once', () => {
    let s = reduceMessage(connected(), snapshot(1));
    const msg = { type: 'device_new', seq: 2, data: { mode: 'SIMULATION', device: { id: 'c', ip: 'c' } } };
    s = reduceMessage(s, msg);
    expect(s.topology.SIMULATION.nodes.map((n) => n.id)).toEqual(['a', 'b', 'c']);
    const again = reduceMessage(s, { ...msg, seq: 3 });
    expect(again.topology).toBe(s.topology);
  });
});

describe('reduceMessage — status, reset, heartbeat', () => {
  it('updates monitoring status', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'monitoring_status', seq: 2, data: { state: 'LIVE', live: { active: true, interface: 'eth0' } } });
    expect(s.status.state).toBe('LIVE');
    expect(s.status.live.interface).toBe('eth0');
    expect(reduceMessage(s, { type: 'simulation_status', seq: 3, data: { nope: true } })).toBe(s);
  });

  it('data_reset SIMULATION clears only simulation data', () => {
    let s = reduceMessage(connected(), snapshot(1, { recent_alerts: [alert(1), alert(2, { mode: 'LIVE' })], recent_packets: [packet(1, 'LIVE'), packet(2, 'SIMULATION')] }));
    s = reduceMessage(s, { type: 'data_reset', seq: 2, data: { scope: 'SIMULATION' } }, 777);
    expect(s.alerts.map((a) => a.id)).toEqual([2]);
    expect(s.packets.map((p) => p.mode)).toEqual(['LIVE']);
    expect(s.topology.SIMULATION).toBeNull();
    expect(s.series.SIMULATION).toEqual([]);
    expect(s.resetVersion).toBe(1);
    expect(s.lastReset).toEqual({ scope: 'SIMULATION', at: 777 });
  });

  it('data_reset all clears everything', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'data_reset', seq: 2, data: { scope: 'all' } });
    expect(s.alerts).toEqual([]);
    expect(s.packets).toEqual([]);
    expect(s.topology).toEqual({ LIVE: null, SIMULATION: null });
  });

  it('heartbeat updates server uptime', () => {
    let s = reduceMessage(connected(), snapshot(1));
    s = reduceMessage(s, { type: 'heartbeat', seq: 2, data: { uptime_seconds: 120, clients: 2 } }, 9000);
    expect(s.server.uptime_seconds).toBe(120);
    expect(s.server.clients).toBe(2);
    expect(s.server.version).toBe('2.0.0');
    expect(s.server.receivedAt).toBe(9000);
  });
});
