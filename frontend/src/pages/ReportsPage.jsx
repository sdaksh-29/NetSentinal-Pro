import { useState } from 'react';
import { CalendarDays, CalendarRange, Download, FileDown, FileSpreadsheet, FileText, History, Layers, RefreshCw } from 'lucide-react';
import { api, downloadCsv, downloadReport } from '../lib/api';
import { formatBytes, formatDate, formatDateTime, formatNumber, humanizeEnum, localDayEndISO, localDayStartISO, todayLocalISO } from '../lib/format';
import { validateDateRange } from '../lib/validation';
import { useApiQuery } from '../hooks/useApiQuery';
import { useResetVersion } from '../store/wsStore';
import { toast } from '../store/toastStore';
import { PageHeader } from '../components/SimulationBanner';
import { Badge, ModeBadge, SessionStatusBadge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, SkeletonRows } from '../components/ui/Card';
import { EmptyState, ErrorState } from '../components/ui/EmptyState';
import { Field, Pagination } from '../components/ui/Form';
import { SegmentedControl, Tabs } from '../components/ui/Tabs';

const MODE_OPTIONS = [
  { value: 'ALL', label: 'All modes' },
  { value: 'LIVE', label: 'Live' },
  { value: 'SIMULATION', label: 'Simulation' },
];

function GenerateReport({ onGenerated }) {
  const today = todayLocalISO();
  const [type, setType] = useState('daily');
  const [date, setDate] = useState(today);
  const [sessionId, setSessionId] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState(today);
  const [mode, setMode] = useState('ALL');
  const [errors, setErrors] = useState({});
  const [busy, setBusy] = useState(false);
  const sessions = useApiQuery((signal) => api.sessions({ page_size: 100 }, { signal }), [], { enabled: type === 'session' });
  const sessionList = Array.isArray(sessions.data) ? sessions.data : [];

  function validate() {
    const e = {};
    if (type === 'daily') {
      if (!date) e.date = 'Choose the day to report on.';
      else if (date > today) e.date = 'The report date cannot be in the future.';
    }
    if (type === 'session' && !sessionId) e.session = 'Choose a monitoring or simulation session.';
    if (type === 'custom') {
      const r = validateDateRange(from, to, { required: true, allowFuture: false, today });
      if (r) e[r.field] = r.message;
    }
    return e;
  }

  async function submit(evt) {
    evt.preventDefault();
    const e = validate();
    setErrors(e);
    if (Object.keys(e).length) return;
    // tz_offset_minutes makes daily/custom reports cover the operator's local calendar days.
    const tz = new Date().getTimezoneOffset();
    const body =
      type === 'daily'
        ? { report_type: 'daily', date, mode, tz_offset_minutes: tz }
        : type === 'session'
          ? { report_type: 'session', session_id: Number(sessionId) }
          : { report_type: 'custom', date_from: from, date_to: to, mode, tz_offset_minutes: tz };
    setBusy(true);
    try {
      const { data } = await api.generateReport(body);
      if (data && data.has_data === false) toast.warning('Report generated — no data in period', `${data.id}: the PDF states clearly that no records exist for this period.`);
      else toast.success('Report generated', `${data.id} · ${formatBytes(data.file_size)}`);
      onGenerated(data);
    } catch (err) {
      if (err.code === 'VALIDATION_ERROR' && Array.isArray(err.details) && err.details.length) {
        toast.error('Invalid report request', err.details.map((d) => `${d.field}: ${d.message}`).join('; '));
      } else toast.error('Report generation failed', err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader title="Generate report" subtitle="PDF built from stored database records" icon={FileText} />
      <Tabs
        className="px-3"
        size="sm"
        value={type}
        onChange={(t) => {
          setType(t);
          setErrors({});
        }}
        tabs={[
          { id: 'daily', label: 'Daily', icon: CalendarDays },
          { id: 'session', label: 'Session', icon: History },
          { id: 'custom', label: 'Custom range', icon: CalendarRange },
        ]}
      />
      <form className="space-y-4 p-4" onSubmit={submit} noValidate role="tabpanel" id={`panel-${type}`} aria-labelledby={`tab-${type}`}>
        {type === 'daily' && (
          <Field label="Day" required error={errors.date} help="All activity recorded on this calendar day.">
            {(p) => <input {...p} type="date" className="input" value={date} max={today} onChange={(e) => setDate(e.target.value)} />}
          </Field>
        )}
        {type === 'session' && (
          <Field label="Session" required error={errors.session} help={sessions.error ? undefined : 'The report covers exactly this session.'}>
            {(p) =>
              sessions.loading ? (
                <div className="skeleton h-8 w-full" />
              ) : sessions.error ? (
                <p className="text-[12px] text-crit">Could not load sessions: {sessions.error.message}</p>
              ) : sessionList.length === 0 ? (
                <p className="text-[12px] text-fg-3">No sessions recorded yet — start Live Monitoring or run a simulation first.</p>
              ) : (
                <select {...p} className="select" value={sessionId} onChange={(e) => setSessionId(e.target.value)}>
                  <option value="">Select a session…</option>
                  {sessionList.map((s) => (
                    <option key={s.id} value={s.id}>
                      #{s.id} · {s.mode} · {s.mode === 'SIMULATION' ? s.scenario || 'simulation' : s.interface || 'capture'} · {formatDateTime(s.started_at)} · {s.status}
                    </option>
                  ))}
                </select>
              )
            }
          </Field>
        )}
        {type === 'custom' && (
          <div className="grid grid-cols-2 gap-3">
            <Field label="From" required error={errors.from}>
              {(p) => <input {...p} type="date" className="input" value={from} max={today} onChange={(e) => setFrom(e.target.value)} />}
            </Field>
            <Field label="To" required error={errors.to}>
              {(p) => <input {...p} type="date" className="input" value={to} max={today} onChange={(e) => setTo(e.target.value)} />}
            </Field>
          </div>
        )}
        {type !== 'session' && (
          <div>
            <span className="label">Data</span>
            <SegmentedControl label="Report mode" size="md" value={mode} onChange={setMode} options={MODE_OPTIONS} />
            <p className="help">Live and simulation data are always labelled separately inside the report.</p>
          </div>
        )}
        <Button type="submit" variant="primary" icon={FileDown} loading={busy}>
          Generate PDF report
        </Button>
      </form>
    </Card>
  );
}

function CsvExport() {
  const today = todayLocalISO();
  const [mode, setMode] = useState('ALL');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [busy, setBusy] = useState(null);
  const rangeError = validateDateRange(from, to);

  async function exportKind(kind) {
    if (rangeError) {
      toast.error('Fix the date range first', rangeError.message);
      return;
    }
    setBusy(kind);
    try {
      const res = await downloadCsv(kind, { mode, date_from: localDayStartISO(from), date_to: localDayEndISO(to) });
      toast.success('CSV exported', `${res.name} (${formatBytes(res.size)})`);
    } catch (err) {
      toast.error('Export failed', err);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader title="CSV export" subtitle="Raw records for spreadsheets (events export is capped at 100 000 rows)" icon={FileSpreadsheet} />
      <div className="space-y-4 p-4">
        <div>
          <span className="label">Data</span>
          <SegmentedControl label="CSV mode" size="md" value={mode} onChange={setMode} options={MODE_OPTIONS} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="From (optional)" error={rangeError && rangeError.field === 'from' ? rangeError.message : null}>
            {(p) => <input {...p} type="date" className="input" value={from} max={today} onChange={(e) => setFrom(e.target.value)} />}
          </Field>
          <Field label="To (optional)" error={rangeError && rangeError.field === 'to' ? rangeError.message : null}>
            {(p) => <input {...p} type="date" className="input" value={to} max={today} onChange={(e) => setTo(e.target.value)} />}
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button icon={Download} onClick={() => exportKind('threats')} loading={busy === 'threats'}>
            threats.csv
          </Button>
          <Button icon={Download} onClick={() => exportKind('events')} loading={busy === 'events'}>
            events.csv
          </Button>
        </div>
      </div>
    </Card>
  );
}

/** Reports: generate PDF reports, list/download them, export CSV. */
export default function ReportsPage() {
  const resetVersion = useResetVersion();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [token, setToken] = useState(0);
  const [downloading, setDownloading] = useState(null);
  const reports = useApiQuery((signal) => api.reports({ page, page_size: pageSize }, { signal }), [page, pageSize, token, resetVersion]);
  const rows = Array.isArray(reports.data) ? reports.data : [];
  const meta = reports.meta || { page, page_size: pageSize, total: rows.length, total_pages: 1 };

  async function download(r) {
    setDownloading(r.id);
    try {
      const res = await downloadReport(r);
      toast.success('Report downloaded', `${res.name} (${formatBytes(res.size)})`);
    } catch (err) {
      toast.error('Download failed', err);
    } finally {
      setDownloading(null);
    }
  }

  return (
    <div className="mx-auto max-w-[1720px] space-y-4 p-5">
      <PageHeader description="Professional PDF reports and CSV exports generated from real database records — a period without data produces a report that says so." />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          <GenerateReport
            onGenerated={() => {
              setPage(1);
              setToken((t) => t + 1);
            }}
          />
          <CsvExport />
        </div>
        <Card className="xl:col-span-8">
          <CardHeader
            title="Generated reports"
            subtitle={meta.total != null ? `${formatNumber(meta.total)} report${meta.total === 1 ? '' : 's'}` : null}
            icon={Layers}
            actions={
              <Button size="sm" icon={RefreshCw} onClick={reports.refetch} loading={reports.refreshing}>
                Refresh
              </Button>
            }
          />
          {reports.loading && rows.length === 0 ? (
            <SkeletonRows rows={5} />
          ) : reports.error && rows.length === 0 ? (
            <ErrorState error={reports.error} onRetry={reports.refetch} />
          ) : rows.length === 0 ? (
            <EmptyState icon={FileText} title="No reports generated yet" message="Use the form to create a daily, session or custom-range PDF report." showSourceActions={false} />
          ) : (
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Report</th>
                    <th scope="col">Type</th>
                    <th scope="col">Period</th>
                    <th scope="col">Mode</th>
                    <th scope="col">Summary</th>
                    <th scope="col">Created</th>
                    <th scope="col" className="text-right">
                      Size
                    </th>
                    <th scope="col">
                      <span className="sr-only">Download</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id}>
                      <td className="max-w-[260px]">
                        <div className="truncate font-medium text-fg" title={r.title}>
                          {r.title}
                        </div>
                        <div className="mono text-[11px] text-fg-3">{r.id}</div>
                      </td>
                      <td>{humanizeEnum(r.report_type)}</td>
                      <td className="mono text-[12px] whitespace-nowrap text-fg-2">
                        {formatDate(r.period_start)}
                        {formatDate(r.period_end) !== formatDate(r.period_start) ? ` → ${formatDate(r.period_end)}` : ''}
                      </td>
                      <td>{r.mode === 'ALL' ? <Badge>ALL</Badge> : <ModeBadge mode={r.mode} short />}</td>
                      <td className="text-[12px]">
                        {r.has_data === false ? (
                          <Badge cssVar="--ns-warn">No data in period</Badge>
                        ) : r.summary ? (
                          <span className="mono text-fg-2">
                            {formatNumber(r.summary.events)} ev · {formatNumber(r.summary.alerts)} alerts
                            {r.summary.critical ? <span className="text-crit"> · {formatNumber(r.summary.critical)} crit</span> : null}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="mono text-[12px] whitespace-nowrap text-fg-3">{formatDateTime(r.created_at)}</td>
                      <td className="mono text-right text-[12px]">{formatBytes(r.file_size)}</td>
                      <td className="text-right">
                        <Button size="sm" icon={Download} onClick={() => download(r)} loading={downloading === r.id} aria-label={`Download ${r.id} PDF`}>
                          PDF
                        </Button>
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
              onPage={setPage}
              onPageSize={(s) => {
                setPageSize(s);
                setPage(1);
              }}
            />
          )}
        </Card>
      </div>
      <SessionsHint />
    </div>
  );
}

function SessionsHint() {
  const sessions = useApiQuery((signal) => api.sessions({ page_size: 5 }, { signal }), []);
  const list = Array.isArray(sessions.data) ? sessions.data : [];
  if (list.length === 0) return null;
  return (
    <Card>
      <CardHeader title="Recent sessions" subtitle="Available for session reports" icon={History} />
      <div className="overflow-x-auto">
        <table className="table table-compact">
          <thead>
            <tr>
              <th scope="col">Session</th>
              <th scope="col">Mode</th>
              <th scope="col">Source</th>
              <th scope="col">Started</th>
              <th scope="col">Status</th>
              <th scope="col" className="text-right">
                Packets
              </th>
              <th scope="col" className="text-right">
                Alerts
              </th>
            </tr>
          </thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.id}>
                <td className="mono">#{s.id}</td>
                <td>
                  <ModeBadge mode={s.mode} short />
                </td>
                <td className="text-fg-2">{s.mode === 'SIMULATION' ? s.scenario || 'simulation' : s.interface || '—'}</td>
                <td className="mono text-[12px] text-fg-3">{formatDateTime(s.started_at)}</td>
                <td>
                  <SessionStatusBadge status={s.status} />
                </td>
                <td className="mono text-right">{formatNumber(s.packets_total)}</td>
                <td className="mono text-right">{formatNumber(s.alerts_count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
