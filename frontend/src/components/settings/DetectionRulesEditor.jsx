import { useMemo } from 'react';
import { THREAT_MODULES, THREAT_TYPES } from '../../lib/constants';
import { Toggle } from '../ui/Form';

function NumberInput({ id, value, onChange, min, max, step, invalid, describedBy, unit, width = 'w-[110px]' }) {
  return (
    <div className="flex items-center gap-1.5">
      <input
        id={id}
        type="number"
        className={`input mono ${width}`}
        value={value}
        min={min}
        max={max}
        step={step}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid ? 'true' : undefined}
        aria-describedby={describedBy}
      />
      {unit && <span className="text-[12px] text-fg-3">{unit}</span>}
    </div>
  );
}

/**
 * Detection rules grouped by module. `drafts` maps rule_id → { enabled, base_score, params }.
 */
export default function DetectionRulesEditor({ rules, drafts, onChange, errors }) {
  const grouped = useMemo(() => {
    const g = new Map();
    for (const t of THREAT_TYPES) g.set(t, []);
    for (const r of rules) {
      if (!g.has(r.threat_type)) g.set(r.threat_type, []);
      g.get(r.threat_type).push(r);
    }
    return Array.from(g.entries()).filter(([, list]) => list.length);
  }, [rules]);

  return (
    <div className="space-y-6">
      {grouped.map(([type, list]) => {
        const mod = THREAT_MODULES[type] || { letter: list[0].module || '?', name: list[0].module_name || type };
        return (
          <section key={type}>
            <h3 className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-fg">
              <span className="mono grid h-6 w-6 place-items-center rounded-md border border-line-strong bg-elevated text-[11px] font-bold text-accent">{list[0].module || mod.letter}</span>
              {list[0].module_name || mod.name}
            </h3>
            <div className="space-y-3">
              {list.map((rule) => {
                const d = drafts[rule.rule_id];
                if (!d) return null;
                const prefix = `rules.${rule.rule_id}`;
                const setDraft = (patch) => onChange(rule.rule_id, { ...d, ...patch });
                return (
                  <div key={rule.rule_id} className={`rounded-[var(--ns-radius-sm)] border p-4 ${d.enabled ? 'border-line bg-panel' : 'border-line bg-panel/50 opacity-80'}`}>
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <p className="text-[13px] font-medium text-fg">{rule.name}</p>
                        <p className="mono text-[11px] text-fg-3">{rule.rule_id}</p>
                        <p className="mt-1 text-[12px] text-fg-2">{rule.description}</p>
                      </div>
                      <Toggle checked={d.enabled} onChange={(v) => setDraft({ enabled: v })} label={d.enabled ? 'Enabled' : 'Disabled'} />
                    </div>
                    <div className="mt-3 flex flex-wrap gap-x-6 gap-y-3">
                      <div>
                        <label htmlFor={`${rule.rule_id}-base`} className="label">
                          Base score (0–100)
                        </label>
                        <NumberInput
                          id={`${rule.rule_id}-base`}
                          value={d.base_score}
                          onChange={(v) => setDraft({ base_score: v })}
                          min={0}
                          max={100}
                          step={1}
                          invalid={errors[`${prefix}.base_score`]}
                          describedBy={`${rule.rule_id}-base-help`}
                          width="w-[90px]"
                        />
                        <p id={`${rule.rule_id}-base-help`} className={errors[`${prefix}.base_score`] ? 'field-error' : 'help'}>
                          {errors[`${prefix}.base_score`] || `default ${rule.default_base_score ?? '—'}`}
                        </p>
                      </div>
                      {Object.entries(rule.param_schema || {}).map(([key, schema]) => {
                        const err = errors[`${prefix}.params.${key}`];
                        const id = `${rule.rule_id}-${key}`;
                        return (
                          <div key={key}>
                            <label htmlFor={id} className="label">
                              {schema.label || key}
                            </label>
                            <NumberInput
                              id={id}
                              value={d.params[key] ?? ''}
                              onChange={(v) => setDraft({ params: { ...d.params, [key]: v } })}
                              min={schema.min}
                              max={schema.max}
                              step={schema.type === 'int' ? 1 : 'any'}
                              unit={schema.unit}
                              invalid={err}
                              describedBy={`${id}-help`}
                            />
                            <p id={`${id}-help`} className={err ? 'field-error' : 'help'}>
                              {err || `${schema.min}–${schema.max}${schema.unit ? ` ${schema.unit}` : ''} · default ${rule.default_params ? rule.default_params[key] : '—'}`}
                            </p>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
}
