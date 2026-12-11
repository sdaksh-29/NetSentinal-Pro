/**
 * Toast notifications (success / error / info / warning / alert).
 */
import { createStore, useStore } from './createStore';

export const toastStore = createStore({ toasts: [] });

const MAX_TOASTS = 5;
let nextId = 1;
const timers = new Map();

export function dismissToast(id) {
  const t = timers.get(id);
  if (t) clearTimeout(t);
  timers.delete(id);
  toastStore.setState((s) => ({ toasts: s.toasts.filter((x) => x.id !== id) }));
}

/**
 * Show a toast.
 * @param {{kind?: 'success'|'error'|'info'|'warning'|'alert', title: string, message?: string,
 *          severity?: string, duration?: number, action?: {label: string, to?: string, onClick?: Function}}} opts
 */
export function showToast(opts) {
  const id = nextId++;
  const kind = opts.kind || 'info';
  const duration = opts.duration ?? (kind === 'error' ? 8000 : kind === 'alert' ? 9000 : 5000);
  const toast = { id, kind, createdAt: Date.now(), ...opts };
  toastStore.setState((s) => {
    const next = [...s.toasts, toast];
    const overflow = next.length - MAX_TOASTS;
    if (overflow > 0) {
      next.slice(0, overflow).forEach((t) => {
        const tm = timers.get(t.id);
        if (tm) clearTimeout(tm);
        timers.delete(t.id);
      });
      return { toasts: next.slice(overflow) };
    }
    return { toasts: next };
  });
  if (duration > 0) timers.set(id, setTimeout(() => dismissToast(id), duration));
  return id;
}

export const toast = {
  success: (title, message, extra) => showToast({ kind: 'success', title, message, ...extra }),
  info: (title, message, extra) => showToast({ kind: 'info', title, message, ...extra }),
  warning: (title, message, extra) => showToast({ kind: 'warning', title, message, ...extra }),
  /** Accepts an Error/ApiError as the message. */
  error: (title, errorOrMessage, extra) =>
    showToast({
      kind: 'error',
      title,
      message: typeof errorOrMessage === 'string' ? errorOrMessage : errorOrMessage?.message || 'Something went wrong.',
      ...extra,
    }),
};

export const useToasts = () => useStore(toastStore, (s) => s.toasts);
