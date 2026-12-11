import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Eye, EyeOff, FlaskConical, Info, Maximize2, Minimize2, Orbit, Radar, RotateCcw, Tags } from 'lucide-react';
import { useUi } from '../../store/settingsStore';
import { useReducedMotion } from '../../hooks/useReducedMotion';
import { useActiveMode } from '../../hooks/useModes';
import { toast } from '../../store/toastStore';
import { formatNumber } from '../../lib/format';
import { topologyEmptyMessage } from '../../lib/modeText';
import { ModeBadge } from '../ui/Badge';
import { Spinner } from '../ui/Button';
import { ErrorBoundary } from '../ui/ErrorBoundary';
import { TopologyLegend } from './TopologyLegend';
import { NodeDetailsPanel } from './NodeDetailsPanel';
import NodeLabel, { NodeTooltip } from '../../scene/NodeLabel';
import { createLabelRegistry, labelRef, nodeSize } from '../../scene/nodeMetrics';

const NetworkGraph = lazy(() => import('../../scene/NetworkGraph'));

let webglSupport = null;
function hasWebGL() {
  if (webglSupport !== null) return webglSupport;
  try {
    const c = document.createElement('canvas');
    webglSupport = Boolean(c.getContext('webgl2') || c.getContext('webgl'));
  } catch {
    webglSupport = false;
  }
  return webglSupport;
}

function SceneFallback({ message }) {
  return (
    <div className="absolute inset-0 grid place-items-center p-6 text-center">
      <div className="max-w-sm">
        <p className="text-[13px] font-semibold text-fg">3D view unavailable</p>
        <p className="mt-1 text-[12px] text-fg-3">{message || 'WebGL is disabled or not supported by this browser/GPU. All data remains available in the tables and charts.'}</p>
      </div>
    </div>
  );
}

function ToolbarButton({ label, onClick, active = false, children }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={label}
      aria-pressed={active}
      title={label}
      className={`grid h-8 w-8 place-items-center rounded-lg border backdrop-blur transition-colors ${
        active ? 'border-accent/60 bg-accent/20 text-accent' : 'border-line-strong bg-panel/80 text-fg-2 hover:bg-hover hover:text-fg'
      }`}
    >
      {children}
    </button>
  );
}

/**
 * 3D topology with controls (reset camera, fullscreen, auto-rotate, labels,
 * legend), hover tooltips, node selection side panel and an empty-state overlay.
 */
export default function TopologyView({ topology, mode, compact = false, className = '', emptyMessage, emptyActions = true }) {
  const ui = useUi();
  const reducedMotion = useReducedMotion();
  const activeMode = useActiveMode();
  const navigate = useNavigate();
  const containerRef = useRef(null);
  const downPos = useRef(null);

  const [selectedId, setSelectedId] = useState(null);
  const [hoveredId, setHoveredId] = useState(null);
  const [autoRotate, setAutoRotate] = useState(Boolean(ui.auto_rotate));
  const [showAllLabels, setShowAllLabels] = useState(Boolean(ui.show_all_labels));
  const [legendOpen, setLegendOpen] = useState(false);
  const [resetToken, setResetToken] = useState(0);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [prefs, setPrefs] = useState({ auto: ui.auto_rotate, labels: ui.show_all_labels });

  // Follow Settings → Appearance defaults when they change.
  if (prefs.auto !== ui.auto_rotate || prefs.labels !== ui.show_all_labels) {
    setPrefs({ auto: ui.auto_rotate, labels: ui.show_all_labels });
    setAutoRotate(Boolean(ui.auto_rotate));
    setShowAllLabels(Boolean(ui.show_all_labels));
  }

  const nodes = useMemo(() => (topology && Array.isArray(topology.nodes) ? topology.nodes : []), [topology]);
  const edgesCount = topology && Array.isArray(topology.edges) ? topology.edges.length : 0;
  const selectedNode = selectedId ? nodes.find((n) => n.id === selectedId) || null : null;
  const hoveredNode = hoveredId ? nodes.find((n) => n.id === hoveredId) || null : null;
  const webgl = useMemo(() => hasWebGL(), []);
  const [labelRegistry] = useState(createLabelRegistry);

  // Labels: router/gateway/server, selected, hovered and threat nodes (or all, when enabled).
  const labelled = useMemo(
    () =>
      nodes.filter(
        (n) =>
          showAllLabels ||
          n.id === selectedId ||
          n.id === hoveredId ||
          n.device_type === 'router' ||
          n.device_type === 'gateway' ||
          (!compact && n.device_type === 'server') ||
          n.status === 'suspicious' ||
          n.status === 'high' ||
          n.status === 'critical',
      ),
    [nodes, showAllLabels, selectedId, hoveredId, compact],
  );

  useEffect(() => {
    const onFs = () => setIsFullscreen(Boolean(document.fullscreenElement) && document.fullscreenElement === containerRef.current);
    document.addEventListener('fullscreenchange', onFs);
    return () => document.removeEventListener('fullscreenchange', onFs);
  }, []);

  useEffect(() => () => {
    document.body.style.cursor = '';
  }, []);

  const toggleFullscreen = useCallback(async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await containerRef.current?.requestFullscreen();
    } catch (err) {
      toast.error('Fullscreen unavailable', err && err.message ? err.message : 'The browser blocked fullscreen mode.');
    }
  }, []);

  const onHover = useCallback((id, leaving) => {
    if (id) setHoveredId(id);
    else setHoveredId((h) => (h === leaving ? null : h));
  }, []);

  const onSelect = useCallback((id) => setSelectedId((cur) => (cur === id ? null : id)), []);

  const onPointerMissed = useCallback((e) => {
    const d = downPos.current;
    if (!d || Math.hypot(e.clientX - d.x, e.clientY - d.y) < 5) setSelectedId(null);
  }, []);

  return (
    <div
      ref={containerRef}
      className={`relative h-full w-full overflow-hidden ${isFullscreen ? '' : 'rounded-[var(--ns-radius)]'} ${className}`}
      style={{ background: 'var(--ns-scene-bg)' }}
      onPointerDown={(e) => {
        downPos.current = { x: e.clientX, y: e.clientY };
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && selectedId) setSelectedId(null);
      }}
    >
      {webgl ? (
        <ErrorBoundary fallback={(err) => <SceneFallback message={`The 3D renderer failed: ${err.message}`} />}>
          <Suspense
            fallback={
              <div className="absolute inset-0 grid place-items-center">
                <Spinner size={20} label="Loading 3D view" />
              </div>
            }
          >
            <NetworkGraph
              topology={topology}
              theme={ui.theme}
              selectedId={selectedNode ? selectedId : null}
              hoveredId={hoveredId}
              onSelect={onSelect}
              onHover={onHover}
              autoRotate={autoRotate}
              reducedMotion={reducedMotion}
              compact={compact}
              resetToken={resetToken}
              onPointerMissed={onPointerMissed}
              labelRegistry={labelRegistry}
            />
          </Suspense>
        </ErrorBoundary>
      ) : (
        <SceneFallback />
      )}

      {/* DOM label overlay, positioned by the scene's label projector */}
      {webgl && (
        <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden="true">
          {labelled.map((n) => (
            <NodeLabel
              key={n.id}
              node={n}
              emphasis={n.id === selectedId}
              refCallback={labelRef(labelRegistry, `label:${n.id}`, n.id, -(nodeSize(n) * 1.9 + 0.12), 'top')}
            />
          ))}
          {hoveredNode && <NodeTooltip key={`tip-${hoveredNode.id}`} node={hoveredNode} refCallback={labelRef(labelRegistry, 'tooltip', hoveredNode.id, nodeSize(hoveredNode) * 2.3 + 0.35, 'bottom')} />}
        </div>
      )}

      {/* status chip */}
      <div className="pointer-events-none absolute top-3 left-3 flex items-center gap-2">
        {mode && <ModeBadge mode={mode} idle={mode !== activeMode} />}
        {nodes.length > 0 && (
          <span className="mono rounded-md border border-line bg-panel/80 px-2 py-0.5 text-[11px] text-fg-2 backdrop-blur">
            {formatNumber(nodes.length)} nodes · {formatNumber(edgesCount)} links
            {topology && topology.truncated ? ` · showing busiest of ${formatNumber(topology.total_nodes)}` : ''}
          </span>
        )}
      </div>

      {/* toolbar */}
      <div className={`absolute top-3 flex gap-1.5 ${selectedNode ? (compact ? 'right-[288px]' : 'right-[338px]') : 'right-3'}`}>
        <ToolbarButton label="Reset camera" onClick={() => setResetToken((t) => t + 1)}>
          <RotateCcw size={14} aria-hidden="true" />
        </ToolbarButton>
        <ToolbarButton label={autoRotate ? 'Stop auto-rotate' : 'Auto-rotate'} active={autoRotate} onClick={() => setAutoRotate((v) => !v)}>
          <Orbit size={14} aria-hidden="true" />
        </ToolbarButton>
        <ToolbarButton label={showAllLabels ? 'Show key labels only' : 'Show all labels'} active={showAllLabels} onClick={() => setShowAllLabels((v) => !v)}>
          <Tags size={14} aria-hidden="true" />
        </ToolbarButton>
        <ToolbarButton label={legendOpen ? 'Hide legend' : 'Show legend'} active={legendOpen} onClick={() => setLegendOpen((v) => !v)}>
          {legendOpen ? <EyeOff size={14} aria-hidden="true" /> : <Info size={14} aria-hidden="true" />}
        </ToolbarButton>
        <ToolbarButton label={isFullscreen ? 'Exit fullscreen' : 'Fullscreen'} onClick={toggleFullscreen} active={isFullscreen}>
          {isFullscreen ? <Minimize2 size={14} aria-hidden="true" /> : <Maximize2 size={14} aria-hidden="true" />}
        </ToolbarButton>
      </div>

      {legendOpen && nodes.length > 0 && (
        <div className="absolute bottom-3 left-3">
          <TopologyLegend compact={compact} />
        </div>
      )}

      {nodes.length === 0 && (
        <div className="absolute inset-0 grid place-items-center p-6">
          <div className="max-w-sm rounded-[var(--ns-radius)] border border-line-strong bg-panel/90 p-5 text-center shadow-2xl backdrop-blur">
            <Eye size={18} className="mx-auto text-fg-3" aria-hidden="true" />
            <p className="mt-2 text-[13px] font-semibold text-fg">No devices observed yet</p>
            <p className="mt-1 text-[12px] text-fg-3">
              {emptyMessage || topologyEmptyMessage(mode)}
            </p>
            {emptyActions && (
              <div className="mt-3 flex justify-center gap-2">
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => navigate('/network')}>
                  <Radar size={13} aria-hidden="true" /> Live Monitoring
                </button>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => navigate('/simulation')}>
                  <FlaskConical size={13} aria-hidden="true" /> Simulation Lab
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {selectedNode && <NodeDetailsPanel node={selectedNode} topology={topology} mode={mode} compact={compact} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
