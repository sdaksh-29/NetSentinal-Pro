import { lazy } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/layout/AppLayout';

const OverviewPage = lazy(() => import('./pages/OverviewPage'));
const LiveNetworkPage = lazy(() => import('./pages/LiveNetworkPage'));
const ThreatIntelPage = lazy(() => import('./pages/ThreatIntelPage'));
const ThreatHistoryPage = lazy(() => import('./pages/ThreatHistoryPage'));
const DevicesPage = lazy(() => import('./pages/DevicesPage'));
const AnalyticsPage = lazy(() => import('./pages/AnalyticsPage'));
const SimulationPage = lazy(() => import('./pages/SimulationPage'));
const ReportsPage = lazy(() => import('./pages/ReportsPage'));
const SettingsPage = lazy(() => import('./pages/SettingsPage'));
const NotFoundPage = lazy(() => import('./pages/NotFoundPage'));

/**
 * NetSentinel Pro — routes. Every page is code-split; the shell (sidebar,
 * top bar, toasts) and the single WebSocket connection live above them.
 */
export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<OverviewPage />} />
        <Route path="network" element={<LiveNetworkPage />} />
        <Route path="threats" element={<Navigate to="/threats/intel" replace />} />
        <Route path="threats/intel" element={<ThreatIntelPage />} />
        <Route path="threats/history" element={<ThreatHistoryPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="analytics" element={<AnalyticsPage />} />
        <Route path="simulation" element={<SimulationPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
