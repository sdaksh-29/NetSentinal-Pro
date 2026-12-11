import {
  ChartArea,
  FileText,
  FlaskConical,
  History,
  LayoutDashboard,
  MonitorSmartphone,
  Network,
  Settings,
  ShieldAlert,
} from 'lucide-react';

/** Sidebar navigation, in display order. `title` is shown in the top bar. */
export const NAV_ITEMS = [
  { to: '/', label: 'Overview', title: 'Security Overview', icon: LayoutDashboard, end: true },
  { to: '/network', label: 'Live Network', title: 'Live Network', icon: Network },
  { to: '/threats/intel', label: 'Threat Intelligence', title: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/threats/history', label: 'Threat History', title: 'Threat History', icon: History },
  { to: '/devices', label: 'Device Inventory', title: 'Device Inventory', icon: MonitorSmartphone },
  { to: '/analytics', label: 'Traffic Analytics', title: 'Traffic Analytics', icon: ChartArea },
  { to: '/simulation', label: 'Simulation Lab', title: 'Simulation Lab', icon: FlaskConical },
  { to: '/reports', label: 'Reports', title: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', title: 'Settings', icon: Settings },
];

export function titleForPath(pathname) {
  const exact = NAV_ITEMS.find((n) => n.to === pathname);
  if (exact) return exact.title;
  const prefix = NAV_ITEMS.filter((n) => n.to !== '/' && pathname.startsWith(n.to)).sort((a, b) => b.to.length - a.to.length)[0];
  return prefix ? prefix.title : 'Page not found';
}
