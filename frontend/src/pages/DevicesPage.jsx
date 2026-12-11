import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { FilterX, Info, RefreshCw, Search } from 'lucide-react';
import { api } from '../lib/api';
import { DEVICE_STATUSES, DEVICE_STATUS_LABELS, DEVICE_TYPES, DEVICE_TYPE_LABELS } from '../lib/constants';
import { formatDateTime, formatNumber, formatRelative } from '../lib/format';
import { validateIpSearch } from '../lib/validation';
import { useApiQuery } from '../hooks/useApiQuery';
import { useDebouncedValue } from '../hooks/useTime';
import { useResetVersion } from '../store/wsStore';
import DeviceDrawer from '../components/devices/DeviceDrawer';
import { PageHeader, SimulationBanner } from '../components/SimulationBanner';
import { DeviceStatusBadge, DeviceTypeLabel, ModeBadge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { Card, SkeletonRows } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { Pagination } from '../components/ui/Form';
import { SegmentedControl } from '../components/ui/Tabs';

const SORTS = [
  { value: '-last_seen', label: 'Last seen (newest)' },
  { value: 'last_seen', label: 'Last seen (oldest)' },
  { value: '-total_events', label: 'Most events' },
  { value: 'total_events', label: 'Fewest events' },
  { value: 'ip', label: 'IP address (A→Z)' },
  { value: '-ip', label: 'IP address (Z→A)' },
  { value: '-first_seen', label: 'First seen (newest)' },
  { value: 'first_seen', label: 'First seen (oldest)' },
];

/** Device Inventory — every IP observed, with inferred type and security status. */
export default function DevicesPage() {
  const [params, setParams] = useSearchParams();
  const resetVersion = useResetVersion();
  const search = params.get('search') || '';
  const status = params.get('status') || '';
  const deviceType = params.get('device_type') || '';
  const mode = params.get('mode') || 'ALL';
  const sort = params.get('sort') || '-last_seen';
  const page = Math.max(1, Number(params.get('page')) || 1);
  const pageSize = [10, 25, 50, 100].includes(Number(params.get('page_size'))) ? Number(params.get('page_size')) : 25;
  const openDevice = params.get('device');

  const update = useCallback(
    (changes, { resetPage = true } = {}) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            if (v == null || v === '' || (k === 'mode' && v === 'ALL') || (k === 'sort' && v === '-last_seen')) next.delete(k);
            else next.set(k, String(v));
          }
          if (resetPage && !('page' in changes)) next.delete('page');
          return next;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  const [searchInput, setSearchInput] = useState(search);
  const [lastSearch, setLastSearch] = useState(search);
  if (lastSearch !== search) {
    setLastSearch(search);
    setSearchInput(search);
  }
  const debounced = useDebouncedValue(searchInput, 350);
  const searchError = validateIpSearch(searchInput);
  useEffect(() => {
    if (debounced.trim() !== search && !validateIpSearch(debounced)) update({ search: debounced.trim() });
  }, [debounced, search, update]);

  const list = useApiQuery(
    (signal) =>
      api.devices(
        { mode, search: search || undefined, status: status || undefined, device_type: deviceType || undefined, sort, page, page_size: pageSize },
        { signal },
      ),
    [mode, search, status, deviceType, sort, page, pageSize, resetVersion],
    { refreshMs: 15000 },
  );
  const rows = Array.isArray(list.data) ? list.data : [];
  const meta = list.meta || { page, page_size: pageSize, total: rows.length, total_pages: 1 };
  const hasFilters = Boolean(search || status || deviceType || mode !== 'ALL');

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader
        description="Every IP address observed in captured or simulated traffic, with an inferred role and its current security status."
        actions={
          <Button icon={RefreshCw} onClick={list.refetch} loading={list.refreshing}>
            Refresh
          </Button>
        }
      />
      {mode === 'SIMULATION' && <SimulationBanner />}

      <Card>
        <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
          <div className="min-w-[220px] flex-1">
            <label htmlFor="dev-search" className="label">
              Search IP
            </label>
            <div className="relative">
              <Search size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-fg-3" aria-hidden="true" />
              <input
                id="dev-search"
                className="input pl-8"
                placeholder="e.g. 192.168.1."
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                aria-invalid={searchError ? 'true' : undefined}
              />
            </div>
            {searchError && (
              <p className="field-error" role="alert">
                {searchError}
              </p>
            )}
          </div>
          <div className="w-[160px]">
            <label htmlFor="dev-status" className="label">
              Status
            </label>
            <select id="dev-status" className="select" value={status} onChange={(e) => update({ status: e.target.value })}>
              <option value="">All statuses</option>
              {DEVICE_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {DEVICE_STATUS_LABELS[s]}
                </option>
              ))}
            </select>
          </div>
          <div className="w-[150px]">
            <label htmlFor="dev-type" className="label">
              Device type
            </label>
            <select id="dev-type" className="select" value={deviceType} onChange={(e) => update({ device_type: e.target.value })}>
              <option value="">All types</option>
              {DEVICE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {DEVICE_TYPE_LABELS[t]}
                </option>
              ))}
            </select>
          </div>
          <div className="w-[190px]">
            <label htmlFor="dev-sort" className="label">
              Sort
            </label>
            <select id="dev-sort" className="select" value={sort} onChange={(e) => update({ sort: e.target.value })}>
              {SORTS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <span className="label">Mode</span>
            <SegmentedControl
              label="Mode filter"
              size="md"
              value={mode}
              onChange={(v) => update({ mode: v })}
              options={[
                { value: 'ALL', label: 'All' },
                { value: 'LIVE', label: 'Live' },
                { value: 'SIMULATION', label: 'Simulation' },
              ]}
            />
          </div>
          {hasFilters && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setSearchInput('');
                setParams(new URLSearchParams(), { replace: true });
              }}
            >
              <FilterX size={13} aria-hidden="true" /> Clear
            </button>
          )}
        </div>

        {list.loading && rows.length === 0 ? (
          <SkeletonRows rows={8} />
        ) : list.error && rows.length === 0 ? (
          <ErrorState error={list.error} onRetry={list.refetch} />
        ) : rows.length === 0 ? (
          hasFilters ? <EmptyState title="No devices match these filters" showSourceActions={false} message="Try clearing a filter." /> : <EmptyState title="No devices observed yet" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">IP address</th>
                  <th scope="col">Label / hostname</th>
                  <th scope="col">Type</th>
                  <th scope="col">First seen</th>
                  <th scope="col">Last seen</th>
                  <th scope="col" className="text-right">
                    Events
                  </th>
                  <th scope="col">Status</th>
                  <th scope="col" className="text-right">
                    Alerts
                  </th>
                  <th scope="col">Mode</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((d) => (
                  <tr
                    key={d.id}
                    tabIndex={0}
                    className={`row-click ${String(d.id) === String(openDevice) ? 'row-selected' : ''}`}
                    onClick={() => update({ device: d.id }, { resetPage: false })}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        update({ device: d.id }, { resetPage: false });
                      }
                    }}
                    aria-label={`Device ${d.ip}, ${DEVICE_STATUS_LABELS[d.status] || d.status}`}
                  >
                    <td className="mono font-medium">
                      {d.ip}
                      {!d.is_internal && <span className="ml-1.5 text-[10px] font-normal text-fg-3 uppercase">ext</span>}
                    </td>
                    <td className="text-fg-2">{d.mode === 'SIMULATION' && d.hostname ? d.hostname : <span className="text-fg-3">—</span>}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <DeviceTypeLabel type={d.device_type} basis={d.type_basis} />
                    </td>
                    <td className="mono text-[12px] whitespace-nowrap text-fg-3">{formatDateTime(d.first_seen)}</td>
                    <td className="mono text-[12px] whitespace-nowrap text-fg-2" title={formatDateTime(d.last_seen)}>
                      {formatRelative(d.last_seen)}
                    </td>
                    <td className="mono text-right">{formatNumber(d.total_events)}</td>
                    <td>
                      <DeviceStatusBadge status={d.status} />
                    </td>
                    <td className="mono text-right">
                      {formatNumber(d.alert_count)}
                      {d.open_alert_count > 0 && <span className="text-[11px] text-high"> ({d.open_alert_count} open)</span>}
                    </td>
                    <td>
                      <ModeBadge mode={d.mode} short />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {rows.length > 0 && (
          <Pagination
            page={meta.page || page}
            pageSize={meta.page_size || pageSize}
            total={meta.total ?? rows.length}
            totalPages={meta.total_pages}
            onPage={(p) => update({ page: p }, { resetPage: false })}
            onPageSize={(s) => update({ page_size: s })}
          />
        )}
      </Card>

      <p className="flex items-start gap-2 text-[12px] text-fg-3">
        <Info size={13} className="mt-0.5 flex-none" aria-hidden="true" />
        Device identity is inferred from observed traffic; MAC addresses / hostnames are not claimed for live devices. Simulated devices carry labels from the simulation profile. Hover a device type to see what it was inferred from.
      </p>

      <DeviceDrawer key={openDevice || 'none'} deviceId={openDevice} open={Boolean(openDevice)} onClose={() => update({ device: null }, { resetPage: false })} />
    </div>
  );
}
