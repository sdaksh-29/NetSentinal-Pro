import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BACKOFF_MAX_MS, PING_INTERVAL_MS, backoffDelay, createWsManager } from './wsManager';

class FakeSocket {
  static instances = [];
  constructor(url) {
    this.url = url;
    this.readyState = 0;
    this.sent = [];
    this.closed = false;
    FakeSocket.instances.push(this);
  }
  send(data) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.closed = true;
    this.readyState = 3;
  }
  // helpers driven by the test
  open() {
    this.readyState = 1;
    this.onopen?.({});
  }
  message(obj) {
    this.onmessage?.({ data: typeof obj === 'string' ? obj : JSON.stringify(obj) });
  }
  serverClose() {
    this.readyState = 3;
    this.onclose?.({ code: 1006 });
  }
}

function makeManager() {
  return createWsManager({
    getUrl: () => 'ws://test/ws',
    WebSocketImpl: FakeSocket,
    random: () => 0.5, // no jitter
  });
}

beforeEach(() => {
  FakeSocket.instances = [];
  vi.useFakeTimers();
  vi.setSystemTime(0);
});

afterEach(() => {
  vi.useRealTimers();
});

const advance = (ms) => vi.advanceTimersByTime(ms);

const snapshotMsg = (seq = 1) => ({
  type: 'snapshot',
  seq,
  data: { status: { state: 'IDLE' }, stats: {}, topology: {}, recent_alerts: [], recent_packets: [] },
});

describe('backoffDelay', () => {
  it('grows exponentially from 1 s and is capped at 15 s', () => {
    const mid = () => 0.5;
    expect(backoffDelay(0, mid)).toBe(1000);
    expect(backoffDelay(1, mid)).toBe(2000);
    expect(backoffDelay(2, mid)).toBe(4000);
    expect(backoffDelay(3, mid)).toBe(8000);
    expect(backoffDelay(4, mid)).toBe(BACKOFF_MAX_MS);
    expect(backoffDelay(20, mid)).toBe(BACKOFF_MAX_MS);
  });

  it('applies bounded jitter', () => {
    expect(backoffDelay(2, () => 0)).toBe(2800);
    expect(backoffDelay(2, () => 1)).toBe(5200);
    expect(backoffDelay(0, () => 0)).toBe(1000); // never below the base
    expect(backoffDelay(10, () => 1)).toBe(BACKOFF_MAX_MS); // never above the cap
  });
});

describe('createWsManager', () => {
  it('start() is idempotent (StrictMode double-mount safe)', () => {
    const m = makeManager();
    m.start();
    m.start();
    expect(FakeSocket.instances).toHaveLength(1);
    expect(m.getState().connection).toBe('connecting');
  });

  it('connects, applies the snapshot and notifies subscribers', () => {
    const m = makeManager();
    const listener = vi.fn();
    m.subscribe(listener);
    m.start();
    const ws = FakeSocket.instances[0];
    ws.open();
    expect(m.getState().connection).toBe('connected');
    ws.message(snapshotMsg());
    expect(m.getState().synced).toBe(true);
    expect(listener).toHaveBeenCalled();
  });

  it('ignores malformed JSON and unknown messages', () => {
    const m = makeManager();
    m.start();
    const ws = FakeSocket.instances[0];
    ws.open();
    ws.message(snapshotMsg());
    const before = m.getState();
    ws.message('{not json');
    ws.message({ type: 'mystery', seq: 2 });
    ws.message('[1,2,3]');
    ws.message('42');
    ws.onmessage?.({ data: new ArrayBuffer(4) });
    expect(m.getState()).toBe(before);
  });

  it('reconnects with exponential back-off after the socket closes', () => {
    const m = makeManager();
    m.start();
    FakeSocket.instances[0].open();
    FakeSocket.instances[0].serverClose();
    expect(m.getState().connection).toBe('disconnected');
    expect(m.getState().nextRetryAt).toBe(1000);
    advance(999);
    expect(FakeSocket.instances).toHaveLength(1);
    advance(1);
    expect(FakeSocket.instances).toHaveLength(2);
    // second failure without ever opening → 2 s
    FakeSocket.instances[1].serverClose();
    advance(1999);
    expect(FakeSocket.instances).toHaveLength(2);
    advance(1);
    expect(FakeSocket.instances).toHaveLength(3);
    // a successful open resets the back-off
    FakeSocket.instances[2].open();
    FakeSocket.instances[2].serverClose();
    expect(m.getState().nextRetryAt).toBe(Date.now() + 1000);
  });

  it('ignores events from stale sockets', () => {
    const m = makeManager();
    m.start();
    const first = FakeSocket.instances[0];
    first.open();
    const staleOnClose = first.onclose;
    const staleOnMessage = first.onmessage;
    m.reconnectNow();
    const second = FakeSocket.instances[1];
    expect(first.closed).toBe(true);
    // even if a late event reaches the old handlers it must not affect state
    staleOnClose({});
    staleOnMessage({ data: JSON.stringify({ type: 'monitoring_status', seq: 99, data: { state: 'LIVE' } }) });
    expect(m.getState().connection).toBe('connecting');
    expect(m.getState().status).toBeNull();
    second.open();
    second.message(snapshotMsg());
    expect(m.getState().status.state).toBe('IDLE');
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('sends ping every 20 s and reconnects when no message arrives for 35 s', () => {
    const m = makeManager();
    m.start();
    const ws = FakeSocket.instances[0];
    ws.open();
    ws.message(snapshotMsg());
    advance(PING_INTERVAL_MS); // t = 20 s
    expect(ws.sent).toEqual([{ type: 'ping' }]);
    ws.message({ type: 'heartbeat', seq: 2, data: { uptime_seconds: 30 } }); // last message at t = 20 s
    advance(20000); // t = 40 s → 20 s of silence: still alive
    expect(ws.closed).toBe(false);
    advance(20000); // t = 60 s → 40 s of silence (> 35 s): dead
    expect(ws.closed).toBe(true);
    expect(m.getState().connection).toBe('disconnected');
    expect(FakeSocket.instances).toHaveLength(1);
    advance(1000);
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('emits discrete events for new alerts only once per id', () => {
    const m = makeManager();
    const events = [];
    m.onEvent((e) => events.push(e));
    m.start();
    const ws = FakeSocket.instances[0];
    ws.open();
    ws.message(snapshotMsg());
    const alert = { id: 7, severity: 'HIGH', detected_at: '2026-11-22T13:00:00Z' };
    ws.message({ type: 'alert', seq: 2, data: alert });
    ws.message({ type: 'alert', seq: 3, data: alert });
    ws.message({ type: 'alert_update', seq: 4, data: { ...alert, status: 'RESOLVED' } });
    const alertEvents = events.filter((e) => e.type === 'alert');
    expect(alertEvents.map((e) => e.isNew)).toEqual([true, false]);
    expect(events.some((e) => e.type === 'alert_update')).toBe(true);
    expect(m.getState().alerts).toHaveLength(1);
    expect(m.getState().alerts[0].status).toBe('RESOLVED');
  });

  it('stop() closes the socket and does not reconnect', () => {
    const m = makeManager();
    m.start();
    FakeSocket.instances[0].open();
    m.stop();
    expect(FakeSocket.instances[0].closed).toBe(true);
    advance(60000);
    expect(FakeSocket.instances).toHaveLength(1);
    expect(m.getState().connection).toBe('disconnected');
  });
});
