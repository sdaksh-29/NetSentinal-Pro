import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowDown, ArrowUp, ArrowUpDown, Download, FilterX, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { api, downloadCsv } from '../lib/api';
import { ALERT_STATUSES, SEVERITIES, THREAT_TYPES, THREAT_TYPE_LABELS } from '../lib/constants';
import { alertSource, alertTarget, formatDateTime, formatNumber, formatRelative, localDayEndISO, localDayStartISO } from '../lib/format';
import { parseList, validateDateRange, validateIpSearch } from '../lib/validation';
import { useApiQuery } from '../hooks/useApiQuery';
import { useDebouncedValue } from '../hooks/useTime';
import { toast } from '../store/toastStore';
import { useResetVersion, wsManager } from '../store/wsStore';
import ThreatDetailDrawer from '../components/threats/ThreatDetailDrawer';
import { PageHeader, SimulationBanner } from '../components/SimulationBanner';
import { AlertStatusBadge, ModeBadge, SeverityBadge } from '../components/ui/Badge';
import { severityVar } from '../components/ui/tones';
import { Button } from '../components/ui/Button';
import { Card, SkeletonRows } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { Pagination } from '../components/ui/Form';
import { SegmentedControl } from '../components/ui/Tabs';

const SORTS = [
  { value: '-detected_at', label: 'Newest first' },
  { value: 'detected_at', label: 'Oldest first' },
  { value: '-risk_score', label: 'Highest risk first' },
  { value: 'risk_score', label: 'Lowest risk first' },
  { value: '-last_seen', label: 'Recently active first' },
];

const STATUS_VARS = { OPEN: '--ns-accent', ACKNOWLEDGED: '--ns-warn', RESOLVED: '--ns-ok' };

function Chip({ active, onClick, children, cssVar = '--ns-accent', label }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      aria-label={label}
      onClick={onClick}
      className="h-7 rounded-md border px-2.5 text-[11px] font-semibold tracking-wide transition-colors"
      style={
        active
          ? {
              color: `color-mix(in oklab, var(${cssVar}) 85%, white)`,
              background: `color-mix(in oklab, var(${cssVar}) 16%, transparent)`,
              borderColor: `color-mix(in oklab, var(${cssVar}) 50%, transparent)`,
            }
          : { color: 'var(--ns-text-3)', borderColor: 'var(--ns-border-strong)', background: 'var(--ns-bg-panel)' }
      }
    >
      {children}
    </button>
  );
}

function SortHeader({ label, field, sort, onSort, align = 'left' }) {
  const active = sort === field || sort === `-${field}`;
  const desc = sort === `-${field}`;
  const Icon = !active ? ArrowUpDown : desc ? ArrowDown : ArrowUp;
  return (
    <th scope="col" className={align === 'right' ? 'text-right' : ''} aria-sort={active ? (desc ? 'descending' : 'ascending') : 'none'}>
      <button type="button" className="inline-flex items-center gap-1 uppercase hover:text-fg-2" onClick={() => onSort(active && desc ? field : `-${field}`)}>
        {label}
        <Icon size={11} aria-hidden="true" />
      </button>
    </th>
  );
}

/** Threat History — the alert management centre. Filters live in the URL so links can deep-link. */
export default function ThreatHistoryPage() {
  const [params, setParams] = useSearchParams();
  const resetVersion = useResetVersion();

  const search = params.get('search') || '';
  const severity = parseList(params.get('severity'));
  const status = parseList(params.get('status'));
  const threatType = params.get('threat_type') || '';
  const mode = params.get('mode') || 'ALL';
  const dateFrom = params.get('date_from') || '';
  const dateTo = params.get('date_to') || '';
  const sort = params.get('sort') || '-detected_at';
  const page = Math.max(1, Number(params.get('page')) || 1);
  const pageSize = [10, 25, 50, 100].includes(Number(params.get('page_size'))) ? Number(params.get('page_size')) : 25;
  const openAlert = params.get('alert');

  const update = useCallback(
    (changes, { resetPage = true } = {}) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            if (v == null || v === '' || (Array.isArray(v) && v.length === 0) || (k === 'mode' && v === 'ALL') || (k === 'sort' && v === '-detected_at')) next.delete(k);
            else next.set(k, Array.isArray(v) ? v.join(',') : String(v));
          }
          if (resetPage && !('page' in changes)) next.delete('page');
          return next;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  // Search box: local text, debounced into the URL; follows external URL changes (deep links).
  const [searchInput, setSearchInput] = useState(search);
  const [lastSearchParam, setLastSearchParam] = useState(search);
  if (lastSearchParam !== search) {
    setLastSearchParam(search);
    setSearchInput(search);
  }
  const debouncedSearch = useDebouncedValue(searchInput, 350);
  const searchError = validateIpSearch(searchInput);
  useEffect(() => {
    if (debouncedSearch.trim() !== search && !validateIpSearch(debouncedSearch)) update({ search: debouncedSearch.trim() });
  }, [debouncedSearch, search, update]);

  const dateError = validateDateRange(dateFrom, dateTo);

  const query = useMemo(
    () => ({
      mode,
      search: search || undefined,
      severity,
      status,
      threat_type: threatType || undefined,
      // Local calendar days → ISO instants, so filtering matches the operator's days (not UTC days).
      date_from: localDayStartISO(dateFrom),
      date_to: localDayEndISO(dateTo),
      sort,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [mode, search, severity.join(','), status.join(','), threatType, dateFrom, dateTo, sort],
  );

  const list = useApiQuery((signal) => api.threats({ ...query, page, page_size: pageSize }, { signal }), [query, page, pageSize, resetVersion], { enabled: !dateError });

  // Live updates: in-place row updates + "N new alerts" pill.
  const [overrides, setOverrides] = useState({});
  const [newCount, setNewCount] = useState(0);
  const [drawerVersion, setDrawerVersion] = useState(0);
  const [lastFetch, setLastFetch] = useState(list.fetchedAt);
  if (lastFetch !== list.fetchedAt) {
    setLastFetch(list.fetchedAt);
    setOverrides({});
    setNewCount(0);
  }

  useEffect(
    () =>
      wsManager.onEvent((evt) => {
        if (evt.type === 'alert' && evt.isNew && (mode === 'ALL' || evt.alert.mode === mode)) setNewCount((n) => n + 1);
        if (evt.type === 'alert_update') setOverrides((o) => ({ ...o, [evt.alert.id]: evt.alert }));
        if (evt.type === 'alert_update' && String(evt.alert.id) === String(openAlert)) setDrawerVersion((v) => v + 1);
      }),
    [mode, openAlert],
  );

  const rows = useMemo(() => (Array.isArray(list.data) ? list.data.map((r) => overrides[r.id] || r) : []), [list.data, overrides]);
  const meta = list.meta || { page, page_size: pageSize, total: rows.length, total_pages: 1 };
  const hasFilters = Boolean(search || severity.length || status.length || threatType || mode !== 'ALL' || dateFrom || dateTo);

  const [exporting, setExporting] = useState(false);
  async function exportCsv() {
    if (dateError) {
      toast.error('Fix the filters first', dateError.message);
      return;
    }
    setExporting(true);
    try {
      const res = await downloadCsv('threats', query);
      toast.success('CSV exported', `${res.name} (${formatNumber(res.size)} bytes) with the current filters.`);
    } catch (err) {
      toast.error('Export failed', err);
    } finally {
      setExporting(false);
    }
  }

  function toggle(listValue, value, key) {
    const next = listValue.includes(value) ? listValue.filter((v) => v !== value) : [...listValue, value];
    update({ [key]: next });
  }

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader
        description="Every alert stored in the database. Filter, investigate the evidence, acknowledge or resolve, and keep investigation notes."
        actions={
          <>
            <Button icon={RefreshCw} onClick={list.refetch} loading={list.refreshing}>
              Refresh
            </Button>
            <Button variant="secondary" icon={Download} onClick={exportCsv} loading={exporting}>
              Export CSV
            </Button>
          </>
        }
      />
      {mode === 'SIMULATION' && <SimulationBanner />}

      <Card>
        <div className="space-y-3 border-b border-line p-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[220px] flex-1">
              <label htmlFor="th-search" className="label">
                Search IP (source or destination)
              </label>
              <div className="relative">
                <Search size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-fg-3" aria-hidden="true" />
                <input
                  id="th-search"
                  className="input pl-8"
                  placeholder="e.g. 10.0.0.66"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  aria-invalid={searchError ? 'true' : undefined}
                  aria-describedby={searchError ? 'th-search-err' : undefined}
                />
              </div>
              {searchError && (
                <p id="th-search-err" className="field-error" role="alert">
                  {searchError}
                </p>
              )}
            </div>
            <div className="w-[190px]">
              <label htmlFor="th-type" className="label">
                Threat type
              </label>
              <select id="th-type" className="select" value={threatType} onChange={(e) => update({ threat_type: e.target.value })}>
                <option value="">All types</option>
                {THREAT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {THREAT_TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="th-from" className="label">
                From
              </label>
              <input id="th-from" type="date" className="input w-[150px]" value={dateFrom} onChange={(e) => update({ date_from: e.target.value })} aria-invalid={dateError && dateError.field === 'from' ? 'true' : undefined} />
            </div>
            <div>
              <label htmlFor="th-to" className="label">
                To
              </label>
              <input id="th-to" type="date" className="input w-[150px]" value={dateTo} onChange={(e) => update({ date_to: e.target.value })} aria-invalid={dateError && dateError.field === 'to' ? 'true' : undefined} />
            </div>
            <div className="w-[190px]">
              <label htmlFor="th-sort" className="label">
                Sort
              </label>
              <select id="th-sort" className="select" value={sort} onChange={(e) => update({ sort: e.target.value })}>
                {SORTS.map((s) => (
                  <option key={s.value} value={s.value}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          {dateError && (
            <p className="field-error" role="alert">
              {dateError.message}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity filter">
              <span className="mr-1 text-[12px] text-fg-3">Severity</span>
              {SEVERITIES.map((s) => (
                <Chip key={s} active={severity.includes(s)} cssVar={severityVar(s)} onClick={() => toggle(severity, s, 'severity')}>
                  {s}
                </Chip>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Status filter">
              <span className="mr-1 text-[12px] text-fg-3">Status</span>
              {ALERT_STATUSES.map((s) => (
                <Chip key={s} active={status.includes(s)} cssVar={STATUS_VARS[s]} onClick={() => toggle(status, s, 'status')}>
                  {s}
                </Chip>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[12px] text-fg-3">Mode</span>
              <SegmentedControl
                label="Mode filter"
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
                className="btn btn-ghost btn-sm ml-auto"
                onClick={() => {
                  setSearchInput('');
                  setParams(new URLSearchParams(), { replace: true });
                }}
              >
                <FilterX size={13} aria-hidden="true" /> Clear filters
              </button>
            )}
          </div>
        </div>

        {newCount > 0 && (
          <div className="flex justify-center border-b border-line bg-accent/5 py-2">
            <button type="button" className="btn btn-sm btn-primary" onClick={() => (page === 1 ? list.refetch() : update({ page: 1 }, { resetPage: false }))}>
              <ShieldAlert size={13} aria-hidden="true" /> {newCount} new alert{newCount === 1 ? '' : 's'} — refresh
            </button>
          </div>
        )}

        {list.loading && rows.length === 0 ? (
          <SkeletonRows rows={8} />
        ) : list.error && rows.length === 0 ? (
          <ErrorState error={list.error} onRetry={list.refetch} />
        ) : rows.length === 0 ? (
          hasFilters ? (
            <EmptyState title="No alerts match these filters" message="Try widening the date range or clearing some filters." showSourceActions={false} />
          ) : (
            <EmptyState title="No alerts recorded yet" />
          )
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <SortHeader label="Detected" field="detected_at" sort={sort} onSort={(v) => update({ sort: v })} />
                  <SortHeader label="Severity / risk" field="risk_score" sort={sort} onSort={(v) => update({ sort: v })} />
                  <th scope="col">Threat</th>
                  <th scope="col">Source → Destination</th>
                  <th scope="col">Status</th>
                  <th scope="col">Mode</th>
                  <th scope="col" className="text-right">
                    Hits
                  </th>
                  <th scope="col">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr
                    key={a.id}
                    tabIndex={0}
                    className={`row-click ${String(a.id) === String(openAlert) ? 'row-selected' : ''}`}
                    onClick={() => update({ alert: a.id }, { resetPage: false })}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        update({ alert: a.id }, { resetPage: false });
                      }
                    }}
                    aria-label={`Alert ${a.id}: ${a.severity} ${THREAT_TYPE_LABELS[a.threat_type] || a.threat_type} from ${alertSource(a)}`}
                  >
                    <td className="mono text-[12px] whitespace-nowrap text-fg-2" title={formatDateTime(a.detected_at)}>
                      {formatDateTime(a.detected_at)}
                    </td>
                    <td>
                      <SeverityBadge severity={a.severity} score={a.risk_score} />
                    </td>
                    <td className="max-w-[260px]">
                      <div className="truncate font-medium text-fg">{THREAT_TYPE_LABELS[a.threat_type] || a.threat_type}</div>
                      <div className="truncate text-[11px] text-fg-3">{a.rule_name}</div>
                    </td>
                    <td className="mono text-[12px] whitespace-nowrap">
                      <span className={a.source_ip ? '' : 'text-fg-3 italic'}>{alertSource(a)}</span> <span className="text-fg-3">→</span>{' '}
                      <span className={a.destination_ip ? '' : 'text-fg-3 italic'}>{alertTarget(a)}</span>
                    </td>
                    <td>
                      <AlertStatusBadge status={a.status} />
                    </td>
                    <td>
                      <ModeBadge mode={a.mode} short />
                    </td>
                    <td className="mono text-right">{formatNumber(a.occurrences)}</td>
                    <td className="mono text-[12px] whitespace-nowrap text-fg-3">{formatRelative(a.last_seen)}</td>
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

      <ThreatDetailDrawer
        key={openAlert || 'none'}
        alertId={openAlert}
        refreshToken={drawerVersion}
        open={Boolean(openAlert)}
        onClose={() => update({ alert: null }, { resetPage: false })}
        onUpdated={(updated) => {
          if (updated) setOverrides((o) => ({ ...o, [updated.id]: updated }));
          else list.refetch();
        }}
      />
    </div>
  );
}
