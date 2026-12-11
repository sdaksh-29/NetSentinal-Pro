import { describe, expect, it } from 'vitest';
import {
  draftToSection,
  parseNetworks,
  ruleDraftChanged,
  ruleDraftToPayload,
  rulesToDrafts,
  sectionDirty,
  settingsToDrafts,
  validateRuleDraft,
  validateSectionDraft,
} from './settingsForm';

const settings = {
  capture: { interface: null, filter_preset: 'ip', promiscuous: false, internal_networks: ['10.0.0.0/8', '192.168.0.0/16'], max_events_per_second: 200 },
  alerts: { cooldown_seconds: 60, toast_min_severity: 'MEDIUM', sound: false, status_window_minutes: 60 },
  retention: { event_retention_days: 7, max_events: 200000, alert_retention_days: 90 },
  simulation: { speed: 1.0, seed: 42, background_traffic: true, autostart_normal: false },
  ui: { theme: 'navy', reduced_motion: false, show_all_labels: false, auto_rotate: false, operator_name: 'Operator' },
};

const rule = {
  rule_id: 'port_scan.distinct_ports',
  enabled: true,
  base_score: 50,
  params: { threshold: 10, window_seconds: 5 },
  param_schema: { threshold: { label: 'Distinct ports', min: 2, max: 1000, type: 'int' }, window_seconds: { label: 'Time window', min: 1, max: 3600, type: 'float' } },
};

describe('settings drafts', () => {
  it('round-trips settings through drafts', () => {
    const drafts = settingsToDrafts(settings);
    expect(drafts.capture.internal_networks).toBe('10.0.0.0/8\n192.168.0.0/16');
    expect(draftToSection('capture', drafts.capture)).toEqual(settings.capture);
    expect(draftToSection('simulation', drafts.simulation)).toEqual(settings.simulation);
    expect(draftToSection('alerts', drafts.alerts)).toEqual(settings.alerts);
    expect(sectionDirty('capture', drafts.capture, settings)).toBe(false);
    expect(sectionDirty('capture', { ...drafts.capture, promiscuous: true }, settings)).toBe(true);
  });

  it('validates sections with backend ranges', () => {
    const d = settingsToDrafts(settings);
    expect(validateSectionDraft('capture', d.capture)).toEqual({});
    expect(validateSectionDraft('capture', { ...d.capture, max_events_per_second: '5' })).toHaveProperty('capture.max_events_per_second');
    expect(validateSectionDraft('capture', { ...d.capture, internal_networks: '10.0.0.0/8\nnot-a-cidr' })['capture.internal_networks']).toMatch(/CIDR/);
    expect(validateSectionDraft('capture', { ...d.capture, internal_networks: '' })['capture.internal_networks']).toMatch(/at least one/);
    expect(validateSectionDraft('alerts', { ...d.alerts, cooldown_seconds: '2' })).toHaveProperty('alerts.cooldown_seconds');
    expect(validateSectionDraft('simulation', { ...d.simulation, seed: '1.5' })['simulation.seed']).toMatch(/whole number/);
    expect(validateSectionDraft('ui', { ...d.ui, operator_name: '<script>' })['ui.operator_name']).toMatch(/letters/);
    expect(validateSectionDraft('ui', { ...d.ui, operator_name: 'Dr. Asha (Lab-2)' })).toEqual({});
  });

  it('parses network lists separated by newlines or commas', () => {
    expect(parseNetworks(' 10.0.0.0/8 ,\n\n192.168.0.0/16\n')).toEqual(['10.0.0.0/8', '192.168.0.0/16']);
  });
});

describe('rule drafts', () => {
  it('detects changes, validates params and builds payloads', () => {
    const drafts = rulesToDrafts([rule]);
    const d = drafts[rule.rule_id];
    expect(ruleDraftChanged(rule, d)).toBe(false);
    const changed = { ...d, params: { ...d.params, threshold: '25' } };
    expect(ruleDraftChanged(rule, changed)).toBe(true);
    expect(validateRuleDraft(rule, changed)).toEqual({});
    expect(ruleDraftToPayload(rule, changed)).toEqual({ rule_id: rule.rule_id, enabled: true, base_score: 50, params: { threshold: 25, window_seconds: 5 } });
    const bad = { ...d, base_score: '120', params: { threshold: '1', window_seconds: '2.5' } };
    const errs = validateRuleDraft(rule, bad);
    expect(errs[`rules.${rule.rule_id}.base_score`]).toMatch(/at most 100/);
    expect(errs[`rules.${rule.rule_id}.params.threshold`]).toMatch(/at least 2/);
    expect(errs[`rules.${rule.rule_id}.params.window_seconds`]).toBeUndefined();
  });
});
