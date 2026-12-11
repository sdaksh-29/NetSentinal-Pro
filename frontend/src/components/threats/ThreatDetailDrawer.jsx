import { useState } from 'react';
import { CheckCircle2, Eye, ListChecks, MessageSquarePlus, RotateCcw, ShieldCheck } from 'lucide-react';
import { api } from '../../lib/api';
import { THREAT_TYPE_LABELS, canTransition } from '../../lib/constants';
import { formatAlertRoute, formatDateTime, formatRelative, humanizeEnum, toMillis } from '../../lib/format';
import { useApiQuery } from '../../hooks/useApiQuery';
import { useUi } from '../../store/settingsStore';
import { toast } from '../../store/toastStore';
import { AlertStatusBadge, Badge, ModeBadge, SeverityBadge } from '../ui/Badge';
import { severityVar } from '../ui/tones';
import { Button } from '../ui/Button';
import { SkeletonRows } from '../ui/Card';
import { ErrorState } from '../ui/EmptyState';
import { Drawer } from '../ui/Overlay';

const NOTE_MAX = 2000;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;

function renderEvidenceValue(value) {
  if (value == null) return '—';
  if (Array.isArray(value)) {
    if (value.length === 0) return '—';
    const shown = value.slice(0, 40).map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v)));
    return shown.join(', ') + (value.length > 40 ? ` … (+${value.length - 40})` : '');
  }
  if (typeof value === 'object') return JSON.stringify(value);
  if (typeof value === 'string' && ISO_RE.test(value) && !Number.isNaN(toMillis(value))) return formatDateTime(value);
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  return String(value);
}

function Section({ title, icon: Icon, children, aside }) {
  return (
    <section className="border-b border-line px-5 py-4">
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-2 uppercase">
          {Icon && <Icon size={13} aria-hidden="true" />}
          {title}
        </h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** Threat detail drawer: evidence, score breakdown, actions, notes. */
export default function ThreatDetailDrawer({ alertId, open, onClose, onUpdated, refreshToken = 0 }) {
  const ui = useUi();
  const detail = useApiQuery((signal) => api.threat(alertId, { signal }), [alertId, refreshToken], { enabled: open && alertId != null });
  const [busy, setBusy] = useState(null);
  const [note, setNote] = useState('');
  const [noteError, setNoteError] = useState(null);
  const [savingNote, setSavingNote] = useState(false);
  const a = detail.data && String(detail.data.id) === String(alertId) ? detail.data : null;
  const author = (ui.operator_name || 'Operator').slice(0, 40);

  async function transition(status) {
    setBusy(status);
    try {
      const { data } = await api.updateThreat(alertId, { status, author });
      toast.success(`Alert ${status === 'OPEN' ? 'reopened' : status.toLowerCase()}`, `${THREAT_TYPE_LABELS[data.threat_type] || 'Alert'} #${data.id} is now ${data.status}.`);
      detail.refetch();
      onUpdated?.(data);
    } catch (err) {
      toast.error('Status change failed', err);
    } finally {
      setBusy(null);
    }
  }

  async function addNote(e) {
    e.preventDefault();
    const text = note.trim();
    if (text.length < 1) {
      setNoteError('Write a note before saving (1–2000 characters).');
      return;
    }
    if (text.length > NOTE_MAX) {
      setNoteError(`Notes are limited to ${NOTE_MAX} characters (currently ${text.length}).`);
      return;
    }
    setSavingNote(true);
    setNoteError(null);
    try {
      await api.addThreatNote(alertId, { text, author });
      setNote('');
      toast.success('Note added', 'The investigation note was saved.');
      detail.refetch();
      onUpdated?.(null);
    } catch (err) {
      if (err.code === 'VALIDATION_ERROR') setNoteError(err.message);
      else toast.error('Could not save note', err);
    } finally {
      setSavingNote(false);
    }
  }

  const total = a && Array.isArray(a.score_breakdown) ? a.score_breakdown.reduce((n, f) => n + (Number(f.points) || 0), 0) : null;

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width={600}
      title={a ? a.title || THREAT_TYPE_LABELS[a.threat_type] : `Alert #${alertId ?? ''}`}
      subtitle={
        a ? (
          <span className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={a.severity} score={a.risk_score} />
            <AlertStatusBadge status={a.status} />
            <ModeBadge mode={a.mode} />
            <span className="mono text-fg-3">#{a.id}</span>
          </span>
        ) : null
      }
      footer={
        a && (
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" icon={Eye} disabled={!canTransition(a.status, 'ACKNOWLEDGED')} loading={busy === 'ACKNOWLEDGED'} onClick={() => transition('ACKNOWLEDGED')}>
              Acknowledge
            </Button>
            <Button variant="primary" icon={CheckCircle2} disabled={!canTransition(a.status, 'RESOLVED')} loading={busy === 'RESOLVED'} onClick={() => transition('RESOLVED')}>
              Resolve
            </Button>
            <Button variant="ghost" icon={RotateCcw} disabled={!canTransition(a.status, 'OPEN')} loading={busy === 'OPEN'} onClick={() => transition('OPEN')}>
              Reopen
            </Button>
            <span className="ml-auto text-[11px] text-fg-3">Acting as {author}</span>
          </div>
        )
      }
    >
      {detail.loading && !a ? (
        <SkeletonRows rows={8} />
      ) : detail.error && !a ? (
        <ErrorState error={detail.error} onRetry={detail.refetch} title={detail.error.code === 'NOT_FOUND' ? 'Alert not found' : undefined} />
      ) : a ? (
        <div className="text-[13px]">
          {a.mode === 'SIMULATION' && (
            <div className="border-b border-line bg-sim/10 px-5 py-2 text-[12px] text-fg-2">
              <strong className="text-sim">SIMULATION</strong> — this alert was produced by synthetic events, not real network traffic.
            </div>
          )}
          <Section title="Summary">
            <p className="text-fg-2">{a.description}</p>
            <dl className="mt-3 grid grid-cols-[130px_1fr] gap-x-3 gap-y-1.5 text-[12px]">
              <dt className="text-fg-3">Source → target</dt>
              <dd className="mono text-fg">
                {formatAlertRoute(a)}
              </dd>
              <dt className="text-fg-3">Threat type</dt>
              <dd className="text-fg">{THREAT_TYPE_LABELS[a.threat_type] || a.threat_type}</dd>
              <dt className="text-fg-3">Rule</dt>
              <dd className="text-fg">
                {a.rule_name} <span className="mono text-fg-3">({a.rule_id})</span>
              </dd>
              <dt className="text-fg-3">Occurrences</dt>
              <dd className="mono text-fg">{a.occurrences}</dd>
              <dt className="text-fg-3">Detected</dt>
              <dd className="mono text-fg">{formatDateTime(a.detected_at)}</dd>
              <dt className="text-fg-3">First / last seen</dt>
              <dd className="mono text-fg">
                {formatDateTime(a.first_seen)} → {formatDateTime(a.last_seen)}
              </dd>
              <dt className="text-fg-3">Acknowledged</dt>
              <dd className="mono text-fg">{a.acknowledged_at ? formatDateTime(a.acknowledged_at) : '—'}</dd>
              <dt className="text-fg-3">Resolved</dt>
              <dd className="mono text-fg">{a.resolved_at ? formatDateTime(a.resolved_at) : '—'}</dd>
              <dt className="text-fg-3">Session</dt>
              <dd className="mono text-fg">{a.session_id != null ? `#${a.session_id}` : '—'}</dd>
            </dl>
          </Section>

          <Section title="Risk score" aside={<span className="text-[11px] text-fg-3">Rule-based, not an ML probability</span>}>
            <div className="mb-3 flex items-center gap-3">
              <span className="mono text-[28px] leading-none font-bold" style={{ color: `var(${severityVar(a.severity)})` }}>
                {a.risk_score}
              </span>
              <div className="flex-1">
                <div className="h-2 overflow-hidden rounded-full bg-elevated">
                  <div className="h-full rounded-full" style={{ width: `${Math.min(100, a.risk_score)}%`, background: `var(${severityVar(a.severity)})` }} />
                </div>
                <div className="mono mt-1 flex justify-between text-[10px] text-fg-3">
                  <span>0</span>
                  <span>40</span>
                  <span>60</span>
                  <span>80</span>
                  <span>100</span>
                </div>
              </div>
            </div>
            {Array.isArray(a.score_breakdown) && a.score_breakdown.length > 0 && (
              <table className="table table-compact">
                <thead>
                  <tr>
                    <th scope="col">Factor</th>
                    <th scope="col" className="text-right">
                      Points
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {a.score_breakdown.map((f, i) => (
                    <tr key={`${f.factor}-${i}`}>
                      <td className="text-fg-2">{f.factor}</td>
                      <td className="mono text-right text-fg">{f.points > 0 ? `+${f.points}` : f.points}</td>
                    </tr>
                  ))}
                  <tr>
                    <td className="font-semibold text-fg">Total {total !== a.risk_score ? `(capped at 100)` : ''}</td>
                    <td className="mono text-right font-semibold text-fg">{a.risk_score}</td>
                  </tr>
                </tbody>
              </table>
            )}
          </Section>

          {Array.isArray(a.evidence_summary) && a.evidence_summary.length > 0 && (
            <Section title="Evidence summary">
              <ul className="list-disc space-y-1 pl-5 text-fg-2">
                {a.evidence_summary.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            </Section>
          )}

          {a.evidence && typeof a.evidence === 'object' && Object.keys(a.evidence).length > 0 && (
            <Section title="Evidence details">
              <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-1.5 text-[12px]">
                {Object.entries(a.evidence).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-fg-3">{humanizeEnum(k)}</dt>
                    <dd className="mono break-words text-fg">{renderEvidenceValue(v)}</dd>
                  </div>
                ))}
              </dl>
            </Section>
          )}

          {Array.isArray(a.recommended_actions) && a.recommended_actions.length > 0 && (
            <Section title="Recommended actions" icon={ListChecks}>
              <ol className="space-y-1.5">
                {a.recommended_actions.map((s, i) => (
                  <li key={i} className="flex gap-2 text-fg-2">
                    <span className="mono mt-0.5 grid h-4 w-4 flex-none place-items-center rounded bg-elevated text-[10px] text-fg-3">{i + 1}</span>
                    {s}
                  </li>
                ))}
              </ol>
            </Section>
          )}

          <Section title={`Investigation notes (${(a.notes || []).length})`} icon={MessageSquarePlus}>
            {(a.notes || []).length === 0 ? (
              <p className="text-[12px] text-fg-3">No notes yet. Document what you checked and what you concluded.</p>
            ) : (
              <ul className="space-y-2">
                {a.notes
                  .slice()
                  .sort((x, y) => toMillis(y.created_at) - toMillis(x.created_at))
                  .map((n) => (
                    <li key={n.id} className="rounded-lg border border-line bg-panel px-3 py-2">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-fg-3">
                        <span className="font-medium text-fg-2">{n.author || 'Operator'}</span>
                        {n.action && n.action !== 'NOTE' && (
                          <Badge cssVar={n.action === 'RESOLVED' ? '--ns-ok' : n.action === 'ACKNOWLEDGED' ? '--ns-warn' : '--ns-accent'}>{n.action}</Badge>
                        )}
                        <span className="mono ml-auto" title={formatDateTime(n.created_at)}>
                          {formatRelative(n.created_at)}
                        </span>
                      </div>
                      {n.text && <p className="mt-1 text-[12px] whitespace-pre-wrap text-fg">{n.text}</p>}
                    </li>
                  ))}
              </ul>
            )}
            <form className="mt-3 space-y-2" onSubmit={addNote} noValidate>
              <label htmlFor="note-text" className="label">
                Add a note
              </label>
              <textarea
                id="note-text"
                className="textarea"
                rows={3}
                value={note}
                onChange={(e) => {
                  setNote(e.target.value);
                  if (noteError) setNoteError(null);
                }}
                placeholder="e.g. Confirmed with the lab administrator that 10.0.0.66 is not an authorised scanner."
                aria-invalid={noteError ? 'true' : undefined}
                aria-describedby="note-help"
                maxLength={NOTE_MAX + 200}
              />
              <div className="flex items-center justify-between gap-2">
                <span id="note-help" className={`mono text-[11px] ${note.trim().length > NOTE_MAX ? 'text-crit' : 'text-fg-3'}`}>
                  {note.trim().length}/{NOTE_MAX}
                </span>
                <Button type="submit" variant="secondary" size="sm" icon={ShieldCheck} loading={savingNote}>
                  Save note
                </Button>
              </div>
              {noteError && (
                <p className="field-error" role="alert">
                  {noteError}
                </p>
              )}
            </form>
          </Section>
        </div>
      ) : null}
    </Drawer>
  );
}
