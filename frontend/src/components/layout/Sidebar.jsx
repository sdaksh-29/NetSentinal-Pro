import { NavLink } from 'react-router-dom';
import { PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { NAV_ITEMS } from '../../lib/nav';
import { useHealth } from '../../store/healthStore';
import { useWs } from '../../store/wsStore';
import { Logo } from './Logo';

/** Left navigation. Collapses to icons (manually or automatically on narrow screens). */
export function Sidebar({ collapsed, onToggle, overlay = false }) {
  const health = useHealth();
  const wsVersion = useWs((s) => (s.server ? s.server.version : null));
  const version = wsVersion || (health.data && health.data.version);

  return (
    <nav
      aria-label="Primary"
      className={`flex h-full flex-col border-r border-line bg-panel transition-[width] duration-200 ${overlay ? 'shadow-2xl' : ''}`}
      style={{ width: collapsed ? 'var(--ns-sidebar-w-collapsed)' : 'var(--ns-sidebar-w)' }}
    >
      <div className={`flex h-[var(--ns-topbar-h)] flex-none items-center border-b border-line ${collapsed ? 'justify-center px-2' : 'px-4'}`}>
        <Logo collapsed={collapsed} />
      </div>

      <ul className="flex-1 space-y-0.5 overflow-y-auto px-2 py-3">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.end}
                title={collapsed ? item.label : undefined}
                aria-label={collapsed ? item.label : undefined}
                className={({ isActive }) =>
                  `group relative flex h-9 items-center gap-3 rounded-lg text-[13px] font-medium transition-colors ${collapsed ? 'justify-center px-0' : 'px-3'} ${
                    isActive ? 'bg-elevated text-fg' : 'text-fg-2 hover:bg-hover hover:text-fg'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && <span className="absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-r bg-accent" aria-hidden="true" />}
                    <Icon size={16} className={isActive ? 'text-accent' : 'text-fg-3 group-hover:text-fg-2'} aria-hidden="true" />
                    {!collapsed && <span className="flex-1 truncate">{item.label}</span>}
                  </>
                )}
              </NavLink>
            </li>
          );
        })}
      </ul>

      <div className={`flex flex-none items-center border-t border-line p-2 ${collapsed ? 'justify-center' : 'justify-between'}`}>
        {!collapsed && <span className="mono px-2 text-[11px] text-fg-3">{version ? `backend v${version}` : 'backend version —'}</span>}
        <button
          type="button"
          className="btn btn-ghost btn-icon btn-sm"
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <PanelLeftOpen size={15} aria-hidden="true" /> : <PanelLeftClose size={15} aria-hidden="true" />}
        </button>
      </div>
    </nav>
  );
}
