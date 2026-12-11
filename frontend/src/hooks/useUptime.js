import { useNow } from './useTime';

/**
 * Backend uptime that keeps ticking locally between polls.
 * (Upgraded from the original client-side counter: the source of truth is now
 * the backend's `uptime_seconds`; we only add the seconds elapsed since it was received.)
 *
 * @param {number|null|undefined} uptimeSeconds value reported by the backend
 * @param {number|null|undefined} receivedAt local epoch ms when it was received
 * @param {boolean} live keep ticking (false when the backend is unreachable)
 * @returns {number|null} seconds, or null when unknown
 */
export function useUptime(uptimeSeconds, receivedAt, live = true) {
  const now = useNow(1000);
  if (typeof uptimeSeconds !== 'number' || !receivedAt) return null;
  if (!live) return uptimeSeconds;
  return uptimeSeconds + Math.max(0, Math.floor((now - receivedAt) / 1000));
}
