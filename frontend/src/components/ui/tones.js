/**
 * Badge/tint helpers shared by UI components (kept out of component files so
 * React Fast Refresh keeps working).
 */

/** CSS custom properties that tint a badge with one of the theme colours. */
export function tone(cssVar, strength = 14) {
  return {
    '--badge-fg': `color-mix(in oklab, var(${cssVar}) 82%, white)`,
    '--badge-bg': `color-mix(in oklab, var(${cssVar}) ${strength}%, transparent)`,
    '--badge-border': `color-mix(in oklab, var(${cssVar}) 38%, transparent)`,
  };
}

const SEVERITY_VARS = { LOW: '--ns-sev-low', MEDIUM: '--ns-warn', HIGH: '--ns-high', CRITICAL: '--ns-crit' };
const DEVICE_STATUS_VARS = { normal: '--ns-ok', suspicious: '--ns-warn', high: '--ns-high', critical: '--ns-crit', inactive: '--ns-neutral' };

export function severityVar(severity) {
  return SEVERITY_VARS[severity] || '--ns-neutral';
}

export function statusVar(status) {
  return DEVICE_STATUS_VARS[status] || '--ns-neutral';
}
