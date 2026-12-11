import { useMemo, useState } from 'react';
import { Pause, Play, Search } from 'lucide-react';
import { PROTOCOLS } from '../lib/constants';
import { formatEndpoint, formatNumber, formatTime } from '../lib/format';
import { ModeBadge, ProtocolBadge } from './ui/Badge';

/**
 * Live packet feed (upgraded from the original terminal EventLog): sampled
 * packet summaries from the WebSocket, newest first, with pause, protocol
 * filter and IP search. Only metadata is shown — payloads are never captured.
 */
export default function EventLog({ packets, mode, maxRows = 120, height = 360, emptyHint }) {
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState(null);
  const [protocol, setProtocol] = useState('ALL');
  const [query, setQuery] = useState('');

  const source = paused && frozen ? frozen : packets;
  const rows = useMemo(() => {
    const q = query.trim();
    return source
      .filter((p) => (!mode || p.mode === mode) && (protocol === 'ALL' || p.protocol === protocol) && (!q || (p.src_ip || '').includes(q) || (p.dst_ip || '').includes(q)))
      .slice(0, maxRows);
  }, [source, mode, protocol, query, maxRows]);

  function togglePause() {
    if (paused) {
      setPaused(false);
      setFrozen(null);
    } else {
      setFrozen(packets);
      setPaused(true);
    }
  }

  return (
    <div className="flex flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
        <div className="relative min-w-[160px] flex-1">
          <Search size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-fg-3" aria-hidden="true" />
          <input className="input h-7 pl-8 text-[12px]" placeholder="Filter by IP…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Filter packets by IP address" />
        </div>
        <select className="select h-7 w-[110px] text-[12px]" value={protocol} onChange={(e) => setProtocol(e.target.value)} aria-label="Filter packets by protocol">
          <option value="ALL">All protocols</option>
          {PROTOCOLS.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <button type="button" className={`btn btn-sm ${paused ? 'btn-primary' : 'btn-secondary'}`} onClick={togglePause} aria-pressed={paused}>
          {paused ? <Play size={12} aria-hidden="true" /> : <Pause size={12} aria-hidden="true" />}
          {paused ? 'Resume' : 'Pause'}
        </button>
      </div>
      <div className="overflow-auto" style={{ height }}>
        {rows.length === 0 ? (
          <div className="grid h-full place-items-center px-6 text-center text-[12px] text-fg-3">
            {packets.length === 0 || (mode && !packets.some((p) => p.mode === mode))
              ? emptyHint || 'No packets received yet. Packet samples appear here while a capture or simulation is running.'
              : 'No packets match the current filter.'}
          </div>
        ) : (
          <table className="table table-compact">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Proto</th>
                <th scope="col">Source → Destination</th>
                <th scope="col" className="text-right">
                  Size
                </th>
                <th scope="col">Flags</th>
                <th scope="col">Info</th>
                {!mode && <th scope="col">Mode</th>}
              </tr>
            </thead>
            <tbody className="mono text-[12px]">
              {rows.map((p) => (
                <tr key={p.id} className={paused ? '' : 'entry-in'}>
                  <td className="whitespace-nowrap text-fg-3">{formatTime(p.ts)}</td>
                  <td>
                    <ProtocolBadge protocol={p.protocol} />
                  </td>
                  <td className="whitespace-nowrap">
                    <span className="text-fg">{formatEndpoint(p.src_ip, p.src_port)}</span>
                    <span className="px-1.5 text-fg-3">→</span>
                    <span className="text-fg">{formatEndpoint(p.dst_ip, p.dst_port)}</span>
                  </td>
                  <td className="text-right whitespace-nowrap text-fg-2">{formatNumber(p.size)} B</td>
                  <td className="text-fg-2">{p.tcp_flags || '—'}</td>
                  <td className="max-w-[340px] truncate text-fg-3" title={p.info || ''}>
                    {p.info || '—'}
                  </td>
                  {!mode && (
                    <td>
                      <ModeBadge mode={p.mode} short />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <div className="flex items-center justify-between border-t border-line px-4 py-2 text-[11px] text-fg-3">
        <span>
          {paused ? 'Paused — ' : ''}showing <span className="mono text-fg-2">{rows.length}</span> of the latest <span className="mono text-fg-2">{source.length}</span> sampled packets
        </span>
        <span>Metadata only · payloads are never captured</span>
      </div>
    </div>
  );
}
