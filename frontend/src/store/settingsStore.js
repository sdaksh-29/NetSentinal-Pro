/**
 * Application settings from GET /api/settings, shared by every page.
 * The `ui` section is cached in localStorage so the chosen theme survives a
 * backend outage at start-up (the cache is only ever used for appearance).
 */
import { api } from '../lib/api';
import { createStore, useStore } from './createStore';

const UI_CACHE_KEY = 'netsentinel.uiCache';

export const DEFAULT_UI = Object.freeze({
  theme: 'navy',
  reduced_motion: false,
  show_all_labels: false,
  auto_rotate: false,
  operator_name: 'Operator',
});

export const DEFAULT_ALERT_PREFS = Object.freeze({ toast_min_severity: 'MEDIUM', sound: false });

function readUiCache() {
  try {
    const raw = window.localStorage.getItem(UI_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function writeUiCache(ui) {
  try {
    window.localStorage.setItem(UI_CACHE_KEY, JSON.stringify(ui));
  } catch {
    /* storage unavailable */
  }
}

export const settingsStore = createStore({
  status: 'idle', // 'idle' | 'loading' | 'ready' | 'error'
  data: null, // { settings, rules, database }
  error: null,
  loadedAt: null,
  ui: { ...DEFAULT_UI, ...(typeof window !== 'undefined' ? readUiCache() : null) },
});

let inflight = null;

export function applySettingsPayload(data) {
  if (!data || typeof data !== 'object') return;
  const ui = { ...DEFAULT_UI, ...((data.settings && data.settings.ui) || {}) };
  writeUiCache(ui);
  settingsStore.setState((s) => ({ ...s, status: 'ready', data, error: null, loadedAt: Date.now(), ui }));
}

export function loadSettings() {
  if (inflight) return inflight;
  settingsStore.setState((s) => (s.status === 'ready' ? s : { ...s, status: 'loading' }));
  inflight = api
    .settings()
    .then(({ data }) => {
      applySettingsPayload(data);
      return data;
    })
    .catch((error) => {
      settingsStore.setState((s) => ({ ...s, status: s.data ? 'ready' : 'error', error }));
      throw error;
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

/** Fire-and-forget variant for background refreshes. */
export function refreshSettings() {
  loadSettings().catch(() => {});
}

export const useSettingsState = () => useStore(settingsStore, (s) => s);
export const useUi = () => useStore(settingsStore, (s) => s.ui);
export const useSettingsData = () => useStore(settingsStore, (s) => s.data);
export const useRules = () => useStore(settingsStore, (s) => (s.data ? s.data.rules : null));

export function getAlertPrefs() {
  const data = settingsStore.getState().data;
  return { ...DEFAULT_ALERT_PREFS, ...((data && data.settings && data.settings.alerts) || {}) };
}
