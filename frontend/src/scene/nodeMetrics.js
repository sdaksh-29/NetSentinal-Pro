/**
 * Node size metrics shared by the 3D scene and the DOM label overlay
 * (kept free of three.js imports so DOM components can use it cheaply).
 */
export const NODE_SIZES = { router: 0.44, gateway: 0.42, server: 0.36, client: 0.27, unknown: 0.27 };

export function nodeSize(node) {
  const base = NODE_SIZES[node.device_type] || NODE_SIZES.unknown;
  const activity = Math.min(0.3, Math.log10(1 + (node.packets || 0)) / 22);
  return base * (1 + activity);
}

/**
 * Registry of DOM label elements that the scene positions every frame by
 * projecting the animated node positions to screen space. One React root for
 * the whole app (no per-label roots), and no React re-render per frame.
 */
export function createLabelRegistry() {
  return { entries: new Map() };
}

/**
 * Ref callback that registers a label element.
 * @param {{entries: Map}} registry
 * @param {string} key unique key (e.g. "label:192.168.1.10")
 * @param {string} nodeId node to follow
 * @param {number} dy vertical world-space offset from the node centre
 * @param {'top'|'bottom'} anchor 'top' = element hangs below the point, 'bottom' = sits above it
 */
export function labelRef(registry, key, nodeId, dy, anchor = 'top') {
  return (el) => {
    if (el) registry.entries.set(key, { el, nodeId, dy, anchor });
    else registry.entries.delete(key);
  };
}
