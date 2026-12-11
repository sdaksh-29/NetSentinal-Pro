import { useEffect, useId, useRef } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Keep keyboard focus inside `ref` while open; restore it on close. */
function useFocusTrap(ref, open, onClose) {
  useEffect(() => {
    if (!open) return undefined;
    const previously = document.activeElement;
    const node = ref.current;
    const first = node && node.querySelector('[data-autofocus]') ? node.querySelector('[data-autofocus]') : node && node.querySelector(FOCUSABLE);
    (first || node)?.focus({ preventScroll: true });

    function onKey(e) {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose?.();
        return;
      }
      if (e.key !== 'Tab' || !node) return;
      const items = Array.from(node.querySelectorAll(FOCUSABLE)).filter((el) => el.offsetParent !== null);
      if (items.length === 0) return;
      const firstEl = items[0];
      const lastEl = items[items.length - 1];
      if (e.shiftKey && document.activeElement === firstEl) {
        e.preventDefault();
        lastEl.focus();
      } else if (!e.shiftKey && document.activeElement === lastEl) {
        e.preventDefault();
        firstEl.focus();
      }
    }
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('keydown', onKey, true);
      if (previously && previously.focus) previously.focus({ preventScroll: true });
    };
  }, [open, ref, onClose]);
}

/** Right-hand side drawer for details (threat evidence, device details). */
export function Drawer({ open, onClose, title, subtitle, children, footer, width = 560 }) {
  const ref = useRef(null);
  const titleId = useId();
  useFocusTrap(ref, open, onClose);

  // Toasts move left while a drawer is open so they never cover its action buttons.
  useEffect(() => {
    if (!open) return undefined;
    const root = document.documentElement;
    root.style.setProperty('--ns-drawer-offset', `${Math.min(width, window.innerWidth)}px`);
    return () => root.style.removeProperty('--ns-drawer-offset');
  }, [open, width]);

  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[60] flex justify-end">
      <div className="fade-in absolute inset-0 bg-black/55" onClick={onClose} aria-hidden="true" />
      <aside
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className="drawer-in relative flex h-full max-w-[100vw] flex-col border-l border-line-strong bg-panel shadow-2xl outline-none"
        style={{ width }}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <h2 id={titleId} className="truncate text-[15px] font-semibold text-fg">
              {title}
            </h2>
            {subtitle && <div className="mt-1 text-[12px] text-fg-3">{subtitle}</div>}
          </div>
          <button type="button" className="btn btn-ghost btn-icon btn-sm" onClick={onClose} aria-label="Close panel">
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
        {footer && <footer className="border-t border-line px-5 py-3">{footer}</footer>}
      </aside>
    </div>,
    document.body,
  );
}

/** Centered modal dialog. */
export function Modal({ open, onClose, title, children, footer, width = 440, role = 'dialog' }) {
  const ref = useRef(null);
  const titleId = useId();
  useFocusTrap(ref, open, onClose);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[70] grid place-items-center p-4">
      <div className="fade-in absolute inset-0 bg-black/60" onClick={onClose} aria-hidden="true" />
      <div
        ref={ref}
        role={role}
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className="fade-in relative w-full rounded-[var(--ns-radius)] border border-line-strong bg-card shadow-2xl outline-none"
        style={{ maxWidth: width }}
      >
        <div className="px-5 pt-5">
          <h2 id={titleId} className="text-[15px] font-semibold text-fg">
            {title}
          </h2>
        </div>
        <div className="px-5 py-3 text-[13px] text-fg-2">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}
