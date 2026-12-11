import { Link, useLocation } from 'react-router-dom';
import { Compass } from 'lucide-react';
import { NAV_ITEMS } from '../lib/nav';

/** 404 page with links to every section. */
export default function NotFoundPage() {
  const location = useLocation();
  return (
    <div className="grid min-h-full place-items-center p-8">
      <div className="max-w-lg text-center">
        <span className="mx-auto grid h-12 w-12 place-items-center rounded-xl border border-line bg-elevated text-fg-3">
          <Compass size={20} aria-hidden="true" />
        </span>
        <p className="mono mt-4 text-[12px] text-fg-3">404</p>
        <h2 className="mt-1 text-[18px] font-semibold text-fg">Page not found</h2>
        <p className="mt-1 text-[13px] text-fg-2">
          There is no page at <span className="mono text-fg">{location.pathname}</span>.
        </p>
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          {NAV_ITEMS.map((n) => (
            <Link key={n.to} to={n.to} className="btn btn-secondary btn-sm">
              <n.icon size={13} aria-hidden="true" /> {n.label}
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
