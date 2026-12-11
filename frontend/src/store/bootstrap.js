/**
 * Starts the app-wide singletons exactly once (outside React, so StrictMode
 * double-mounting can never open a second WebSocket) and wires side effects:
 * alert toasts / sound, health refresh on reconnect, settings refresh after resets.
 */
import { severityRank, THREAT_TYPE_LABELS } from '../lib/constants';
import { formatAlertRoute } from '../lib/format';
import { refreshHealth, startHealthPolling } from './healthStore';
import { getAlertPrefs, refreshSettings } from './settingsStore';
import { showToast, toast } from './toastStore';
import { wsManager } from './wsStore';

let booted = false;

// Rate limit alert toasts: at most 3 per 5 s; the rest are summarised.
const WINDOW_MS = 5000;
const MAX_IN_WINDOW = 3;
let recentToasts = [];
let suppressed = 0;
let summaryTimer = null;

let audioCtx = null;
/** Short alert tone (WebAudio, no asset files). Exported for Settings → Alerts → "Test sound". */
export function playAlertSound(severity = 'HIGH') {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    audioCtx = audioCtx || new Ctx();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = 'sine';
    osc.frequency.value = severity === 'CRITICAL' ? 880 : 660;
    gain.gain.setValueAtTime(0.0001, audioCtx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.08, audioCtx.currentTime + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + 0.25);
    osc.connect(gain).connect(audioCtx.destination);
    osc.start();
    osc.stop(audioCtx.currentTime + 0.27);
  } catch {
    /* audio blocked until user interaction — ignore */
  }
}

function flushSummary() {
  summaryTimer = null;
  if (suppressed > 0) {
    showToast({
      kind: 'alert',
      severity: 'HIGH',
      title: `${suppressed} more new alert${suppressed === 1 ? '' : 's'}`,
      message: 'Open Threat History to review all alerts.',
      action: { label: 'Threat History', to: '/threats/history' },
    });
    suppressed = 0;
  }
}

function handleNewAlert(alert) {
  const prefs = getAlertPrefs();
  if (severityRank(alert.severity) < severityRank(prefs.toast_min_severity || 'MEDIUM')) return;
  if (prefs.sound) playAlertSound(alert.severity);
  const now = Date.now();
  recentToasts = recentToasts.filter((t) => now - t < WINDOW_MS);
  if (recentToasts.length >= MAX_IN_WINDOW) {
    suppressed += 1;
    if (!summaryTimer) summaryTimer = setTimeout(flushSummary, WINDOW_MS);
    return;
  }
  recentToasts.push(now);
  const type = THREAT_TYPE_LABELS[alert.threat_type] || alert.threat_type || 'Alert';
  showToast({
    kind: 'alert',
    severity: alert.severity,
    mode: alert.mode,
    title: `${alert.severity} · ${alert.title || type}`,
    message: `${formatAlertRoute(alert)} · risk ${alert.risk_score ?? '—'}`,
    action: { label: 'Investigate', to: `/threats/history?alert=${encodeURIComponent(alert.id)}` },
  });
}

export function bootApp() {
  if (booted) return;
  booted = true;

  wsManager.onEvent((evt) => {
    switch (evt.type) {
      case 'alert':
        if (evt.isNew) handleNewAlert(evt.alert);
        break;
      case 'open':
        refreshHealth();
        refreshSettings();
        break;
      case 'data_reset':
        refreshSettings();
        toast.info(
          evt.scope === 'all' ? 'Database was reset' : 'Simulation data was reset',
          evt.scope === 'all' ? 'All events, alerts, devices, sessions and reports were deleted.' : 'All SIMULATION events, alerts and devices were deleted.',
        );
        break;
      case 'monitoring_status': {
        const was = evt.previous && evt.previous.live && evt.previous.live.active;
        const is = evt.status && evt.status.live && evt.status.live.active;
        const err = evt.status && evt.status.live && evt.status.live.last_error;
        if (was && !is && err) toast.error('Live capture stopped', err);
        break;
      }
      default:
        break;
    }
  });

  wsManager.start();
  startHealthPolling();
  refreshSettings();
}
