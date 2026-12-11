import { useSyncExternalStore } from 'react';

/**
 * Minimal external store (no state library): getState / setState / subscribe,
 * consumed with React's useSyncExternalStore.
 */
export function createStore(initialState) {
  let state = initialState;
  const listeners = new Set();
  return {
    getState: () => state,
    setState(update) {
      const next = typeof update === 'function' ? update(state) : { ...state, ...update };
      if (next === state) return;
      state = next;
      for (const l of Array.from(listeners)) l();
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

/**
 * Subscribe to a slice of a store. The selector must return a stable value
 * (a primitive or a reference kept by the store) — derive objects with useMemo.
 */
export function useStore(store, selector) {
  return useSyncExternalStore(
    store.subscribe,
    () => selector(store.getState()),
    () => selector(store.getState()),
  );
}
