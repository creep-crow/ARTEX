export interface VisibilityDocumentLike {
  readonly hidden: boolean;
  addEventListener: (type: "visibilitychange", listener: () => void) => void;
  removeEventListener: (type: "visibilitychange", listener: () => void) => void;
}

export interface VisibilityPollerOptions {
  /** Polling interval in milliseconds. Values <= 0 disable periodic ticks. */
  intervalMs: number;
  /** Whether periodic interval polling and visibility catch-up are active. Defaults to true. */
  enabled?: boolean;
  /** Whether to run one initial execution when started. Defaults to true. */
  immediate?: boolean;
  /**
   * When true, transitioning `enabled` from `true` to `false` after start invalidates any
   * in-flight poll and triggers one final refresh while leaving periodic polling disabled.
   * Defaults to false.
   */
  refreshOnDisable?: boolean;
  /** Injectable document for testing; defaults to globalThis.document when available. */
  document?: VisibilityDocumentLike | null;
  /** Injectable timer functions for deterministic testing. */
  setIntervalFn?: (fn: () => void, ms: number) => ReturnType<typeof setInterval>;
  clearIntervalFn?: (id: ReturnType<typeof setInterval>) => void;
}

export interface VisibilityPollContext {
  /** Monotonically increasing identifier for this poller execution. */
  readonly runId: number;
  /**
   * Returns true only while this run is still the latest started execution on
   * this poller and the poller has not been disposed (e.g. unmount or task switch).
   */
  readonly isCurrent: () => boolean;
}

export interface VisibilityPoller {
  /** Start the poller (runs initial fetch if immediate=true, and attaches interval/visibility listeners if enabled=true). */
  start: () => void;
  /** Enable or disable periodic polling and visibility catch-up without triggering a new initial load. */
  setEnabled: (nextEnabled: boolean, options?: { refreshOnDisable?: boolean }) => void;
  /** Update the polling interval in milliseconds. */
  setIntervalMs: (nextIntervalMs: number) => void;
  /** Trigger an immediate manual execution, even when periodic polling is disabled. */
  refresh: () => Promise<void>;
  /** Stop all timers and remove listeners. */
  dispose: () => void;
}

export function createVisibilityPoller(
  callback: (ctx: VisibilityPollContext) => Promise<void> | void,
  options: VisibilityPollerOptions,
): VisibilityPoller {
  let doc: VisibilityDocumentLike | null = null;
  if (options.document !== undefined) {
    doc = options.document;
  } else if (typeof globalThis.document !== "undefined") {
    doc = globalThis.document;
  }
  const setIntervalFn = options.setIntervalFn ?? ((fn, ms) => setInterval(fn, ms));
  const clearIntervalFn = options.clearIntervalFn ?? ((id) => clearInterval(id));

  let enabled = options.enabled ?? true;
  let intervalMs = options.intervalMs;
  const immediate = options.immediate ?? true;
  const defaultRefreshOnDisable = options.refreshOnDisable ?? false;

  let disposed = false;
  let started = false;
  let inFlightCount = 0;
  let latestRunId = 0;
  let timer: ReturnType<typeof setInterval> | null = null;
  let listenerAttached = false;

  const isHidden = () => Boolean(doc?.hidden);

  const runGuarded = async (force: boolean): Promise<void> => {
    if (disposed) return;
    if (!force && inFlightCount > 0) return;

    const runId = ++latestRunId;
    const ctx: VisibilityPollContext = {
      runId,
      isCurrent: () => !disposed && runId === latestRunId,
    };

    inFlightCount += 1;
    try {
      await callback(ctx);
    } catch {
      // Callers handle their own errors; swallow here to prevent unhandled rejections on interval ticks.
    } finally {
      inFlightCount -= 1;
    }
  };

  const stopTimer = () => {
    if (timer !== null) {
      clearIntervalFn(timer);
      timer = null;
    }
  };

  const startTimer = () => {
    stopTimer();
    if (disposed || !enabled || intervalMs <= 0 || isHidden()) return;
    timer = setIntervalFn(() => {
      if (isHidden()) return;
      void runGuarded(false);
    }, intervalMs);
  };

  const handleVisibilityChange = () => {
    if (disposed || !enabled) return;
    if (isHidden()) {
      stopTimer();
      return;
    }
    void runGuarded(false);
    startTimer();
  };

  const detachListener = () => {
    if (listenerAttached && doc) {
      doc.removeEventListener("visibilitychange", handleVisibilityChange);
      listenerAttached = false;
    }
  };

  const syncSchedule = () => {
    if (disposed || !started) return;
    if (!enabled || intervalMs <= 0) {
      stopTimer();
      detachListener();
      return;
    }
    if (doc && !listenerAttached) {
      doc.addEventListener("visibilitychange", handleVisibilityChange);
      listenerAttached = true;
    }
    if (isHidden()) {
      stopTimer();
    } else {
      startTimer();
    }
  };

  return {
    start() {
      if (disposed || started) return;
      started = true;
      if (immediate) {
        void runGuarded(false);
      }
      syncSchedule();
    },
    setEnabled(nextEnabled: boolean, setOptions?: { refreshOnDisable?: boolean }) {
      const wasEnabled = enabled;
      if (wasEnabled === nextEnabled) return;
      enabled = nextEnabled;
      syncSchedule();
      const shouldRefreshOnDisable = setOptions?.refreshOnDisable ?? defaultRefreshOnDisable;
      if (wasEnabled && !nextEnabled && shouldRefreshOnDisable && started && !disposed) {
        void runGuarded(true);
      }
    },
    setIntervalMs(nextIntervalMs: number) {
      if (intervalMs === nextIntervalMs) return;
      intervalMs = nextIntervalMs;
      syncSchedule();
    },
    refresh() {
      return runGuarded(true);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      stopTimer();
      detachListener();
    },
  };
}
