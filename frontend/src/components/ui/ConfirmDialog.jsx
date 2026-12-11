import { useId, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { Modal } from './Overlay';
import { Button } from './Button';

/**
 * Confirmation dialog. With `confirmText` set (e.g. "RESET"), the operator must
 * type it exactly before the destructive action is enabled.
 */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  confirmText,
  danger = true,
  loading = false,
}) {
  const [typed, setTyped] = useState('');
  const inputId = useId();
  const ok = !confirmText || typed === confirmText;

  function close() {
    setTyped('');
    onClose();
  }

  async function confirm(e) {
    e.preventDefault();
    if (!ok || loading) return;
    const result = await onConfirm();
    if (result !== false) setTyped('');
  }

  return (
    <Modal
      open={open}
      onClose={close}
      title={title}
      role="alertdialog"
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={loading}>
            Cancel
          </Button>
          <Button variant={danger ? 'danger' : 'primary'} onClick={confirm} disabled={!ok} loading={loading}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <form onSubmit={confirm} className="space-y-3">
        <div className="flex gap-3">
          {danger && <AlertTriangle size={18} className="mt-0.5 flex-none text-crit" aria-hidden="true" />}
          <div className="space-y-2">{typeof message === 'string' ? <p>{message}</p> : message}</div>
        </div>
        {confirmText && (
          <div>
            <label htmlFor={inputId} className="label">
              Type <span className="mono font-semibold text-fg">{confirmText}</span> to confirm
            </label>
            <input
              id={inputId}
              className="input mono"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              data-autofocus
              aria-invalid={typed.length > 0 && !ok ? 'true' : undefined}
            />
            {typed.length > 0 && !ok && <p className="field-error">Text does not match.</p>}
          </div>
        )}
      </form>
    </Modal>
  );
}
