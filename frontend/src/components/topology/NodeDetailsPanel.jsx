import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { ArrowDownLeft, ArrowUpRight, ExternalLink, X } from 'lucide-react';
import { api } from '../../lib/api';
import { DEVICE_TYPE_LABELS, THREAT_TYPE_LABELS } from '../../lib/constants';
import { formatAlertRoute, formatBytes, formatDateTime, formatNumber, formatRelative, toMillis } from '../../lib/format';
import { useApiQuery } from '../../hooks/useApiQuery';
import { useAlerts } from '../../store/wsStore';
import { DeviceStatusBadge, ModeBadge, SeverityBadge } from '../ui/Badge';
import { statusVar } from '../ui/tones';
import { Spinner } from '../ui/Button';

function Row({ label, children }) {
  return (
    <div className="flex items-start justify-between gap-3 py-1">
      <dt className="text-fg-3">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

/** Side panel for the selected topology node. */
export function NodeDetailsPanel({ node, topology, mode, onClose, compact = false }) {
  const storeAlerts = useAlerts();

  const peers = useMemo(() => {
    const byId = new Map((topology?.nodes || []).map((n) => [n.id, n]));
    const list = [];
    for (const e of topology?.edges || []) {
      if (e.source === node.id) list.push({ key: e.id, direction: 'outbound', peer: byId.get(e.target), peerId: e.target, edge: e });
      else if (e.target === node.id) list.push({ key: e.id, direction: 'inbound', peer: byId.get(e.source), peerId: e.source, edge: e });
    }
    return list.sort((a, b) => (b.edge.packets || 0) - (a.edge.packets || 0));
  }, [topology, node.id]);

  const remote = useApiQuery(
    (signal) => api.threats({ search: node.ip, mode, page_size: 10, sort: '-detected_at' }, { signal }),
    [node.ip, mode],
  );

  const alerts = useMemo(() => {
    const byId = new Map();
    const matches = (a) => a && (a.source_ip === node.ip || a.destination_ip === node.ip) && (!mode || a.mode === mode);
    for (const a of storeAlerts) if (matches(a)) byId.set(a.id, a);
    for (const a of Array.isArray(remote.data) ? remote.data : []) if (matches(a) && !byId.has(a.id)) byId.set(a.id, a);
    return Array.from(byId.values())
      .sort((x, y) => toMillis(y.detected_at) - toMillis(x.detected_at))
      .slice(0, 6);
  }, [storeAlerts, remote.data, node.ip, mode]);

  return (
    <aside
      className={`absolute top-3 right-3 bottom-3 z-10 flex flex-col overflow-hidden rounded-[var(--ns-radius)] border border-line-strong bg-panel/95 shadow-2xl backdrop-blur ${compact ? 'w-[270px]' : 'w-[320px]'}`}
      aria-label={`Details for ${node.ip}`}
    >
      <header className="flex items-start justify-between gap-2 border-b border-line px-4 py-3">
        <div className="min-w-0">
          <p className="mono truncate text-[14px] font-semibold text-fg">{node.ip}</p>
          <p className="truncate text-[12px] text-fg-3">{node.label && node.label !== node.ip ? node.label : node.is_internal === false ? 'External host' : 'Internal host'}</p>
        </div>
        <button type="button" className="btn btn-ghost btn-icon btn-sm" onClick={onClose} aria-label="Close node details">
          <X size={14} aria-hidden="true" />
        </button>
      </header>
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-3 text-[12px]">
        <div className="flex flex-wrap items-center gap-1.5">
          <DeviceStatusBadge status={node.status} />
          <ModeBadge mode={mode} short />
          {node.is_monitor_host && <span className="badge">This host</span>}
          {node.max_severity && <SeverityBadge severity={node.max_severity} />}
        </div>
        <dl>
          <Row label="Type">{DEVICE_TYPE_LABELS[node.device_type] || 'Unknown'}</Row>
          <Row label="Type basis">
            <span className="text-fg-2">{node.type_basis || '—'}</span>
          </Row>
          <Row label="Network">{node.is_internal === false ? 'External' : 'Internal'}</Row>
          <Row label="First seen">
            <span className="mono">{formatDateTime(node.first_seen)}</span>
          </Row>
          <Row label="Last seen">
            <span className="mono">{formatRelative(node.last_seen)}</span>
          </Row>
          <Row label="Packets">
            <span className="mono">{formatNumber(node.packets)}</span>
          </Row>
          <Row label="Bytes">
            <span className="mono">{formatBytes(node.bytes)}</span>
          </Row>
          <Row label="Alerts">
            <span className="mono">{formatNumber(node.alert_count ?? 0)}</span>
          </Row>
        </dl>

        <section>
          <p className="section-label mb-1.5">Peers ({peers.length})</p>
          {peers.length === 0 ? (
            <p className="text-fg-3">No connections in the current topology window.</p>
          ) : (
            <ul className="space-y-1">
              {peers.slice(0, 12).map((p) => (
                <li key={p.key} className="flex items-center gap-2 rounded-md bg-elevated/60 px-2 py-1.5">
                  {p.direction === 'outbound' ? (
                    <ArrowUpRight size={13} className="flex-none text-accent-2" aria-label="outbound (this node is the source)" />
                  ) : (
                    <ArrowDownLeft size={13} className="flex-none text-warn" aria-label="inbound (this node is the destination)" />
                  )}
                  <span className="mono min-w-0 flex-1 truncate text-fg">{p.peer ? p.peer.ip : p.peerId}</span>
                  <span className="mono text-fg-3">{formatNumber(p.edge.packets)} pkts</span>
                  <span className="h-2 w-2 flex-none rounded-full" style={{ background: `var(${statusVar(p.edge.active ? p.edge.status : 'inactive')})` }} aria-hidden="true" />
                </li>
              ))}
              {peers.length > 12 && <li className="text-fg-3">+ {peers.length - 12} more</li>}
            </ul>
          )}
          <p className="mt-1.5 text-[11px] text-fg-3">↗ this node sent traffic to the peer · ↙ the peer sent traffic to this node</p>
        </section>

        <section>
          <div className="mb-1.5 flex items-center justify-between">
            <p className="section-label">Recent alerts</p>
            {remote.loading && <Spinner size={12} />}
          </div>
          {alerts.length === 0 ? (
            <p className="text-fg-3">{remote.error ? 'Could not load alert history.' : 'No alerts involve this IP.'}</p>
          ) : (
            <ul className="space-y-1.5">
              {alerts.map((a) => (
                <li key={a.id}>
                  <Link
                    to={`/threats/history?alert=${encodeURIComponent(a.id)}`}
                    className="block rounded-md border border-line px-2 py-1.5 transition-colors hover:border-line-strong hover:bg-hover"
                  >
                    <span className="flex items-center gap-1.5">
                      <SeverityBadge severity={a.severity} />
                      <span className="truncate text-fg">{THREAT_TYPE_LABELS[a.threat_type] || a.threat_type}</span>
                    </span>
                    <span className="mono mt-0.5 block text-[11px] text-fg-3">
                      {formatRelative(a.detected_at)} · {formatAlertRoute(a)}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
      <footer className="flex gap-2 border-t border-line px-4 py-2.5">
        <Link to={`/threats/history?search=${encodeURIComponent(node.ip)}`} className="btn btn-secondary btn-sm flex-1">
          Threat history
        </Link>
        <Link
          to={node.device_id != null ? `/devices?device=${encodeURIComponent(node.device_id)}${mode ? `&mode=${mode}` : ''}` : `/devices?search=${encodeURIComponent(node.ip)}${mode ? `&mode=${mode}` : ''}`}
          className="btn btn-secondary btn-sm flex-1"
        >
          <ExternalLink size={12} aria-hidden="true" /> Device
        </Link>
      </footer>
    </aside>
  );
}
