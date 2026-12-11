import { Loader2 } from 'lucide-react';

/** Button with optional icon and loading spinner. Variants map to .btn-* classes. */
export function Button({
  variant = 'secondary',
  size,
  icon: Icon,
  loading = false,
  disabled,
  children,
  className = '',
  type = 'button',
  ...rest
}) {
  const sizeClass = size === 'sm' ? 'btn-sm' : size === 'lg' ? 'btn-lg' : '';
  const iconOnly = !children;
  const iconSize = size === 'lg' ? 16 : size === 'sm' ? 13 : 14;
  return (
    <button
      type={type}
      className={`btn btn-${variant} ${sizeClass} ${iconOnly ? 'btn-icon' : ''} ${className}`}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Loader2 size={iconSize} className="spin" aria-hidden="true" /> : Icon ? <Icon size={iconSize} aria-hidden="true" /> : null}
      {children}
    </button>
  );
}

export function Spinner({ size = 16, label = 'Loading' }) {
  return (
    <span role="status" aria-label={label} className="inline-flex text-fg-3">
      <Loader2 size={size} className="spin" aria-hidden="true" />
    </span>
  );
}
