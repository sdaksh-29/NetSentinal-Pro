/**
 * Settings form helpers: convert API settings ↔ editable drafts (numbers are
 * kept as strings while editing), validate with the same ranges as the
 * backend schemas, and build minimal PUT /api/settings payloads.
 */
import { DEFAULT_FILTER_PRESET, SEVERITIES } from './constants';
import { validateCidr, validateNumber } from './validation';

export const SETTING_RANGES = {
  capture: { max_events_per_second: { min: 10, max: 5000, integer: true, label: 'Max stored events per second' } },
  alerts: {
    cooldown_seconds: { min: 5, max: 3600, integer: true, label: 'Alert cooldown' },
    status_window_minutes: { min: 1, max: 1440, integer: true, label: 'Status window' },
  },
  retention: {
    event_retention_days: { min: 1, max: 365, integer: true, label: 'Event retention' },
    max_events: { min: 1000, max: 5000000, integer: true, label: 'Maximum stored events' },
    alert_retention_days: { min: 1, max: 3650, integer: true, label: 'Alert retention' },
  },
  simulation: {
    speed: { min: 0.25, max: 5, integer: false, label: 'Default speed' },
    seed: { min: 0, max: 2147483647, integer: true, label: 'Default seed' },
  },
};

export const MAX_INTERNAL_NETWORKS = 32;
const OPERATOR_RE = /^[\p{L}\p{N}_ .,'@()-]{1,40}$/u;

const str = (v) => (v == null ? '' : String(v));

export function settingsToDrafts(settings) {
  const s = settings || {};
  const c = s.capture || {};
  return {
    capture: {
      interface: c.interface || '',
      filter_preset: c.filter_preset || DEFAULT_FILTER_PRESET,
      promiscuous: Boolean(c.promiscuous),
      internal_networks: (c.internal_networks || []).join('\n'),
      max_events_per_second: str(c.max_events_per_second),
    },
    alerts: {
      cooldown_seconds: str(s.alerts?.cooldown_seconds),
      toast_min_severity: s.alerts?.toast_min_severity || 'MEDIUM',
      sound: Boolean(s.alerts?.sound),
      status_window_minutes: str(s.alerts?.status_window_minutes),
    },
    retention: {
      event_retention_days: str(s.retention?.event_retention_days),
      max_events: str(s.retention?.max_events),
      alert_retention_days: str(s.retention?.alert_retention_days),
    },
    simulation: {
      speed: str(s.simulation?.speed),
      seed: str(s.simulation?.seed),
      background_traffic: s.simulation?.background_traffic !== false,
      autostart_normal: Boolean(s.simulation?.autostart_normal),
    },
    ui: {
      theme: s.ui?.theme === 'classic' ? 'classic' : 'navy',
      reduced_motion: Boolean(s.ui?.reduced_motion),
      show_all_labels: Boolean(s.ui?.show_all_labels),
      auto_rotate: Boolean(s.ui?.auto_rotate),
      operator_name: s.ui?.operator_name || 'Operator',
    },
  };
}

export function parseNetworks(text) {
  return String(text || '')
    .split(/[\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** Validate one section draft. Returns { "section.field": message }. */
export function validateSectionDraft(section, draft) {
  const errors = {};
  for (const [key, range] of Object.entries(SETTING_RANGES[section] || {})) {
    const err = validateNumber(draft[key], range);
    if (err) errors[`${section}.${key}`] = err;
  }
  if (section === 'capture') {
    const nets = parseNetworks(draft.internal_networks);
    if (nets.length === 0) errors['capture.internal_networks'] = 'List at least one internal network (CIDR), e.g. 192.168.0.0/16';
    else if (nets.length > MAX_INTERNAL_NETWORKS) errors['capture.internal_networks'] = `At most ${MAX_INTERNAL_NETWORKS} networks are allowed (currently ${nets.length}).`;
    else {
      for (const n of nets) {
        const e = validateCidr(n);
        if (e) {
          errors['capture.internal_networks'] = e;
          break;
        }
      }
    }
  }
  if (section === 'alerts' && !SEVERITIES.includes(draft.toast_min_severity)) errors['alerts.toast_min_severity'] = 'Choose a severity.';
  if (section === 'ui') {
    const name = String(draft.operator_name || '').trim();
    if (!name) errors['ui.operator_name'] = 'Operator name is required.';
    else if (!OPERATOR_RE.test(name)) errors['ui.operator_name'] = "Use 1–40 letters, digits, spaces or . , ' @ ( ) - characters.";
    if (!['navy', 'classic'].includes(draft.theme)) errors['ui.theme'] = 'Choose a theme.';
  }
  return errors;
}

/** Convert a section draft into the API shape. */
export function draftToSection(section, draft) {
  switch (section) {
    case 'capture':
      return {
        interface: draft.interface ? draft.interface : null,
        filter_preset: draft.filter_preset,
        promiscuous: Boolean(draft.promiscuous),
        internal_networks: parseNetworks(draft.internal_networks),
        max_events_per_second: Number(draft.max_events_per_second),
      };
    case 'alerts':
      return {
        cooldown_seconds: Number(draft.cooldown_seconds),
        toast_min_severity: draft.toast_min_severity,
        sound: Boolean(draft.sound),
        status_window_minutes: Number(draft.status_window_minutes),
      };
    case 'retention':
      return {
        event_retention_days: Number(draft.event_retention_days),
        max_events: Number(draft.max_events),
        alert_retention_days: Number(draft.alert_retention_days),
      };
    case 'simulation':
      return {
        speed: Number(draft.speed),
        seed: Number(draft.seed),
        background_traffic: Boolean(draft.background_traffic),
        autostart_normal: Boolean(draft.autostart_normal),
      };
    case 'ui':
      return { ...draft, operator_name: String(draft.operator_name || '').trim() };
    default:
      return draft;
  }
}

export function sectionDirty(section, draft, settings) {
  const base = settingsToDrafts(settings)[section];
  return JSON.stringify(base) !== JSON.stringify(draft);
}

// ── detection rules ─────────────────────────────────────────────────────────
export function rulesToDrafts(rules) {
  const out = {};
  for (const r of rules || []) {
    const params = {};
    for (const [k, v] of Object.entries(r.params || {})) params[k] = str(v);
    out[r.rule_id] = { enabled: Boolean(r.enabled), base_score: str(r.base_score), params };
  }
  return out;
}

export function ruleDraftChanged(rule, draft) {
  const base = rulesToDrafts([rule])[rule.rule_id];
  return JSON.stringify(base) !== JSON.stringify(draft);
}

export function validateRuleDraft(rule, draft) {
  const errors = {};
  const scoreErr = validateNumber(draft.base_score, { min: 0, max: 100, integer: true, label: 'Base score' });
  if (scoreErr) errors[`rules.${rule.rule_id}.base_score`] = scoreErr;
  for (const [key, schema] of Object.entries(rule.param_schema || {})) {
    const err = validateNumber(draft.params[key], { min: schema.min, max: schema.max, integer: schema.type === 'int', label: schema.label || key });
    if (err) errors[`rules.${rule.rule_id}.params.${key}`] = err;
  }
  return errors;
}

export function ruleDraftToPayload(rule, draft) {
  const params = {};
  for (const k of Object.keys(rule.param_schema || draft.params)) params[k] = Number(draft.params[k]);
  return { rule_id: rule.rule_id, enabled: Boolean(draft.enabled), base_score: Number(draft.base_score), params };
}
