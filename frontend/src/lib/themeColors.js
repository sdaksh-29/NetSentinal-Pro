import { useUi } from '../store/settingsStore';

/**
 * Concrete colour values per theme, for places where CSS variables cannot be
 * used reliably (SVG presentation attributes in charts, three.js materials).
 */
export const THEME_COLORS = {
  navy: {
    accent: '#3B82F6',
    accent2: '#22D3EE',
    ok: '#22C55E',
    warn: '#EAB308',
    high: '#F97316',
    crit: '#EF4444',
    neutral: '#64748B',
    sevLow: '#94A3B8',
    sim: '#A78BFA',
    grid: '#1E2A44',
    axis: '#64748B',
    text2: '#9AA8C0',
    protocol: { TCP: '#3B82F6', UDP: '#22D3EE', ICMP: '#F97316', DNS: '#A78BFA', OTHER: '#64748B' },
  },
  classic: {
    accent: '#39FF88',
    accent2: '#2BD3A0',
    ok: '#39FF88',
    warn: '#D9A441',
    high: '#FF8A3D',
    crit: '#FF3B30',
    neutral: '#6B7C75',
    sevLow: '#9FACA5',
    sim: '#5EE7FF',
    grid: '#1E2529',
    axis: '#6B7C75',
    text2: '#9FACA5',
    protocol: { TCP: '#39FF88', UDP: '#5EE7FF', ICMP: '#FF8A3D', DNS: '#D9A441', OTHER: '#6B7C75' },
  },
};

export function useThemeColors() {
  const ui = useUi();
  return ui.theme === 'classic' ? THEME_COLORS.classic : THEME_COLORS.navy;
}

export function severityColor(colors, severity) {
  switch (severity) {
    case 'CRITICAL':
      return colors.crit;
    case 'HIGH':
      return colors.high;
    case 'MEDIUM':
      return colors.warn;
    default:
      return colors.sevLow;
  }
}

/** Shared Recharts axis styling for the active theme. */
export function axisProps(colors) {
  return {
    stroke: colors.grid,
    tick: { fill: colors.axis, fontSize: 11 },
    tickLine: false,
    axisLine: { stroke: colors.grid },
  };
}
