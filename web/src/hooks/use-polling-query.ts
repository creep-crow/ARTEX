"use client";

import * as React from "react";

import { createVisibilityPoller } from "@/lib/visibility-poll";

export type AsyncQueryStatus = "loading" | "ready" | "error";

export interface UseAsyncQueryOptions<T> {
  /** When false, the hook skips automatic fetching until enabled becomes true. */
  enabled?: boolean;
  /** Change this key to reset state and start a fresh initial load (e.g. entity ID). */
  resetKey?: string | number;
  /** Optional equality check to avoid unnecessary re-renders on identical payloads. */
  isEqual?: (prev: T, next: T) => boolean;
}

export interface AsyncQueryState<T> {
  status: AsyncQueryStatus;
  data: T | null;
  error: unknown;
  refreshError: unknown;
  isRefreshing: boolean;
  retry: () => void;
  setData: React.Dispatch<React.SetStateAction<T | null>>;
}

export interface UsePollingQueryOptions<T> extends UseAsyncQueryOptions<T> {
  /** Polling interval in milliseconds. */
  intervalMs: number;
}

export function usePollingQuery<T>(fetcher: () => Promise<T>, options: UsePollingQueryOptions<T>): AsyncQueryState<T> {
  const { enabled = true, resetKey, isEqual, intervalMs } = options;

  const [status, setStatus] = React.useState<AsyncQueryStatus>("loading");
  const [data, setDataState] = React.useState<T | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const [refreshError, setRefreshError] = React.useState<unknown>(null);
  const [isRefreshing, setIsRefreshing] = React.useState(false);

  const fetcherRef = React.useRef(fetcher);
  const isEqualRef = React.useRef(isEqual);
  const hasDataRef = React.useRef(false);
  const dataRef = React.useRef<T | null>(null);
  const inFlightRef = React.useRef(false);
  const requestIdRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    fetcherRef.current = fetcher;
  }, [fetcher]);

  React.useEffect(() => {
    isEqualRef.current = isEqual;
  }, [isEqual]);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const setData: React.Dispatch<React.SetStateAction<T | null>> = React.useCallback((action) => {
    setDataState((prev) => {
      const next = typeof action === "function" ? (action as (current: T | null) => T | null)(prev) : action;
      dataRef.current = next;
      hasDataRef.current = next !== null;
      return next;
    });
  }, []);

  const execute = React.useCallback(async (opts: { forceLoading: boolean; allowOverlap: boolean }) => {
    if (inFlightRef.current && !opts.allowOverlap) return;

    const requestId = ++requestIdRef.current;
    inFlightRef.current = true;
    const hasLoaded = hasDataRef.current;

    if (!hasLoaded || opts.forceLoading) {
      setStatus("loading");
      setError(null);
    } else {
      setIsRefreshing(true);
    }

    try {
      const next = await fetcherRef.current();
      if (!mountedRef.current || requestId !== requestIdRef.current) return;

      const prev = dataRef.current;
      const unchanged = hasDataRef.current && prev !== null && isEqualRef.current?.(prev, next) === true;
      if (!unchanged) {
        dataRef.current = next;
        setDataState(next);
      }
      hasDataRef.current = true;
      setStatus("ready");
      setError(null);
      setRefreshError(null);
    } catch (err) {
      if (!mountedRef.current || requestId !== requestIdRef.current) return;

      if (hasDataRef.current) {
        setStatus("ready");
        setRefreshError(err);
      } else {
        setStatus("error");
        setError(err);
      }
    } finally {
      if (requestId === requestIdRef.current) {
        inFlightRef.current = false;
        if (mountedRef.current) {
          setIsRefreshing(false);
        }
      }
    }
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: resetKey intentionally triggers a clean reload.
  React.useEffect(() => {
    requestIdRef.current += 1;
    inFlightRef.current = false;
    hasDataRef.current = false;
    dataRef.current = null;
    setDataState(null);
    setError(null);
    setRefreshError(null);
    setIsRefreshing(false);

    if (!enabled) {
      setStatus("ready");
      return;
    }

    void execute({ forceLoading: true, allowOverlap: true });
    if (intervalMs <= 0) return;

    const poller = createVisibilityPoller(() => execute({ forceLoading: false, allowOverlap: false }), {
      intervalMs,
      enabled: true,
      immediate: false,
    });
    poller.start();

    return () => {
      poller.dispose();
    };
  }, [enabled, intervalMs, resetKey, execute]);

  const retry = React.useCallback(() => {
    if (!enabled) return;
    void execute({ forceLoading: !hasDataRef.current, allowOverlap: true });
  }, [enabled, execute]);

  return {
    status,
    data,
    error,
    refreshError,
    isRefreshing,
    retry,
    setData,
  };
}
