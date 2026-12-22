"use client";

import * as React from "react";

import { createVisibilityPoller, type VisibilityPollContext, type VisibilityPoller } from "@/lib/visibility-poll";

export type { VisibilityPollContext };

export interface UseVisibilityPollOptions {
  /** Polling interval in milliseconds. Values <= 0 disable periodic ticks. */
  intervalMs: number;
  /** Whether periodic polling and visibility catch-up are enabled. Defaults to true. */
  enabled?: boolean;
  /** Whether to run one initial fetch on mount and when resetKey changes, even if enabled is false. Defaults to true. */
  immediate?: boolean;
  /**
   * When true, transitioning `enabled` from `true` to `false` invalidates any in-flight poll
   * and triggers one final refresh while keeping periodic polling stopped. Defaults to false.
   */
  refreshOnDisable?: boolean;
  /** Changing resetKey tears down the current poller and triggers a fresh cycle (including initial load when immediate is true). */
  resetKey?: unknown;
}

export interface UseVisibilityPollResult {
  /** Manually invoke the polling callback immediately, even when periodic polling is disabled. */
  refresh: () => Promise<void>;
}

/**
 * Runs an async callback on a visibility-aware interval with an in-flight guard.
 *
 * - Skips interval and visibility-return ticks while a previous request is still in flight.
 * - Pauses interval ticks while `document.hidden` is true, and fires one catch-up fetch on return.
 * - Passes a `VisibilityPollContext` (`isCurrent()`) so callbacks can discard stale responses when
 *   a manual `refresh()` overlaps a scheduled poll or when `resetKey` changes / component unmounts.
 * - Supports `enabled: false` (e.g. terminal tasks) to stop periodic polling while still running
 *   the initial load (`immediate: true`) and allowing manual `refresh()` calls.
 */
export function useVisibilityPoll(
  callback: (ctx: VisibilityPollContext) => Promise<void> | void,
  options: UseVisibilityPollOptions,
): UseVisibilityPollResult {
  const { intervalMs, enabled = true, immediate = true, refreshOnDisable = false, resetKey } = options;

  const callbackRef = React.useRef(callback);
  const enabledRef = React.useRef(enabled);
  const refreshOnDisableRef = React.useRef(refreshOnDisable);
  const intervalMsRef = React.useRef(intervalMs);
  const pollerRef = React.useRef<VisibilityPoller | null>(null);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  React.useEffect(() => {
    callbackRef.current = callback;
  }, [callback]);

  React.useEffect(() => {
    enabledRef.current = enabled;
    refreshOnDisableRef.current = refreshOnDisable;
    pollerRef.current?.setEnabled(enabled, { refreshOnDisable });
  }, [enabled, refreshOnDisable]);

  React.useEffect(() => {
    intervalMsRef.current = intervalMs;
    pollerRef.current?.setIntervalMs(intervalMs);
  }, [intervalMs]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: resetKey intentionally resets and restarts the polling lifecycle.
  React.useEffect(() => {
    const poller = createVisibilityPoller((ctx) => callbackRef.current(ctx), {
      intervalMs: intervalMsRef.current,
      enabled: enabledRef.current,
      immediate,
      refreshOnDisable: refreshOnDisableRef.current,
    });
    pollerRef.current = poller;
    poller.start();
    return () => {
      poller.dispose();
      if (pollerRef.current === poller) {
        pollerRef.current = null;
      }
    };
  }, [immediate, resetKey]);

  const refresh = React.useCallback(async () => {
    if (pollerRef.current) {
      await pollerRef.current.refresh();
      return;
    }
    try {
      await callbackRef.current({ runId: 0, isCurrent: () => mountedRef.current });
    } catch {
      // Callers handle their own errors.
    }
  }, []);

  return { refresh };
}
