/**
 * Notification bell state: alerts newer than the "read" marker are unread.
 * The marker is the newest detected_at the operator has acknowledged with
 * "Mark all read" (server timestamps, so client clock skew does not matter).
 */
import { useMemo } from 'react';
import { toMillis } from '../lib/format';
import { createStore, useStore } from './createStore';
import { useAlerts } from './wsStore';

const READ_KEY = 'netsentinel.alertsReadAt';

function readMarker() {
  try {
    const v = Number(window.localStorage.getItem(READ_KEY));
    return Number.isFinite(v) ? v : 0;
  } catch {
    return 0;
  }
}

export const notificationsStore = createStore({ readAt: typeof window !== 'undefined' ? readMarker() : 0 });

export function markAllRead(alerts) {
  let max = notificationsStore.getState().readAt;
  for (const a of alerts) {
    const t = toMillis(a.detected_at);
    if (!Number.isNaN(t) && t > max) max = t;
  }
  try {
    window.localStorage.setItem(READ_KEY, String(max));
  } catch {
    /* ignore */
  }
  notificationsStore.setState({ readAt: max });
}

export function countUnread(alerts, readAt) {
  let n = 0;
  for (const a of alerts) {
    const t = toMillis(a.detected_at);
    if (!Number.isNaN(t) && t > readAt) n += 1;
  }
  return n;
}

export function useUnread() {
  const alerts = useAlerts();
  const readAt = useStore(notificationsStore, (s) => s.readAt);
  const unread = useMemo(() => countUnread(alerts, readAt), [alerts, readAt]);
  return { alerts, readAt, unread };
}
