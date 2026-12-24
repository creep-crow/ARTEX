"use client";

import {
  type AsyncQueryState,
  type AsyncQueryStatus,
  type UseAsyncQueryOptions,
  usePollingQuery,
} from "@/hooks/use-polling-query";

export type { AsyncQueryState, AsyncQueryStatus, UseAsyncQueryOptions };

export function useAsyncQuery<T>(fetcher: () => Promise<T>, options: UseAsyncQueryOptions<T> = {}): AsyncQueryState<T> {
  return usePollingQuery(fetcher, { ...options, intervalMs: 0 });
}
