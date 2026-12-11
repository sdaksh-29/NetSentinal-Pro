import { useCallback, useEffect, useRef, useState } from 'react';
import { isAbortError } from '../lib/api';

/**
 * Fetch data from the REST API with loading / error state.
 *
 * @param {(signal: AbortSignal) => Promise<{data: any, meta?: any}>} fetcher
 * @param {Array} deps re-fetch when any dependency changes
 * @param {{enabled?: boolean, refreshMs?: number}} options
 * @returns {{data, meta, error, loading, refreshing, fetchedAt, refetch}}
 *   `loading` is true only while there is no data yet; background refreshes set `refreshing`.
 */
export function useApiQuery(fetcher, deps = [], { enabled = true, refreshMs = 0 } = {}) {
  const [state, setState] = useState({ data: null, meta: null, error: null, loading: enabled, refreshing: false, fetchedAt: null });
  const [token, setToken] = useState(0);
  const fetcherRef = useRef(fetcher);

  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  const refetch = useCallback(() => setToken((t) => t + 1), []);

  useEffect(() => {
    if (!enabled) {
      setState((s) => (s.loading || s.refreshing ? { ...s, loading: false, refreshing: false } : s));
      return undefined;
    }
    const controller = new AbortController();
    let active = true;
    setState((s) => ({ ...s, loading: s.data == null, refreshing: s.data != null }));
    Promise.resolve()
      .then(() => fetcherRef.current(controller.signal))
      .then((res) => {
        if (!active) return;
        setState({ data: res ? res.data : null, meta: res ? res.meta ?? null : null, error: null, loading: false, refreshing: false, fetchedAt: Date.now() });
      })
      .catch((error) => {
        if (!active || isAbortError(error)) return;
        setState((s) => ({ ...s, error, loading: false, refreshing: false }));
      });
    return () => {
      active = false;
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, token, ...deps]);

  useEffect(() => {
    if (!enabled || !refreshMs) return undefined;
    const id = setInterval(refetch, refreshMs);
    return () => clearInterval(id);
  }, [enabled, refreshMs, refetch]);

  return { ...state, refetch };
}
