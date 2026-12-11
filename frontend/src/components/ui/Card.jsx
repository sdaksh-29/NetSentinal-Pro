export function Card({ children, className = '', as: Tag = 'section', ...rest }) {
  return (
    <Tag className={`card ${className}`} {...rest}>
      {children}
    </Tag>
  );
}

/** Card header with title, optional subtitle/icon, and right-aligned actions. */
export function CardHeader({ title, subtitle, icon: Icon, actions, children, className = '' }) {
  return (
    <div className={`card-header ${className}`}>
      <div className="flex min-w-0 items-center gap-2.5">
        {Icon && (
          <span className="grid h-7 w-7 flex-none place-items-center rounded-lg border border-line bg-elevated text-fg-2">
            <Icon size={14} aria-hidden="true" />
          </span>
        )}
        <div className="min-w-0">
          <h2 className="card-title truncate">{title}</h2>
          {subtitle && <p className="card-subtitle truncate">{subtitle}</p>}
        </div>
        {children}
      </div>
      {actions && <div className="flex flex-none items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Skeleton({ className = 'h-4 w-full' }) {
  return <div className={`skeleton ${className}`} aria-hidden="true" />;
}

export function SkeletonRows({ rows = 5, className = '' }) {
  return (
    <div className={`space-y-2 p-4 ${className}`} role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-8 w-full" />
      ))}
    </div>
  );
}
