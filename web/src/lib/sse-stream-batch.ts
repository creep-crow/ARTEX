import type { Activity, LogLine } from "./types";

export const DEFAULT_BATCH_FALLBACK_MS = 50;
export const MAX_LIVE_LOGS = 3000;
export const MAX_HISTORY_LOGS = 5000;

export interface FrameBatcher<T> {
  push(item: T): void;
  flush(): void;
  cancel(): void;
  pendingCount(): number;
}

export interface FrameBatcherOptions {
  fallbackMs?: number;
  requestFrame?: (cb: () => void) => number;
  cancelFrame?: (id: number) => void;
  setTimer?: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimer?: (id: ReturnType<typeof setTimeout>) => void;
}

/**
 * Coalesces rapid incoming frames into a single flush per animation frame,
 * falling back to a timeout (default 50ms) when requestAnimationFrame is paused
 * in background tabs or unavailable.
 */
export function createFrameBatcher<T>(
  onFlush: (batch: T[]) => void,
  options: FrameBatcherOptions = {},
): FrameBatcher<T> {
  const fallbackMs = options.fallbackMs ?? DEFAULT_BATCH_FALLBACK_MS;
  const requestFrame =
    options.requestFrame ??
    (typeof globalThis.requestAnimationFrame === "function"
      ? (cb: () => void) => globalThis.requestAnimationFrame(() => cb())
      : null);
  const cancelFrame =
    options.cancelFrame ??
    (typeof globalThis.cancelAnimationFrame === "function"
      ? (id: number) => globalThis.cancelAnimationFrame(id)
      : null);
  const setTimer = options.setTimer ?? ((cb: () => void, ms: number) => setTimeout(cb, ms));
  const clearTimer = options.clearTimer ?? ((id: ReturnType<typeof setTimeout>) => clearTimeout(id));

  let queue: T[] = [];
  let rafId: number | null = null;
  let timerId: ReturnType<typeof setTimeout> | null = null;

  const clearHandles = () => {
    if (rafId !== null) {
      cancelFrame?.(rafId);
      rafId = null;
    }
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
  };

  const flush = () => {
    clearHandles();
    if (queue.length === 0) return;
    const batch = queue;
    queue = [];
    onFlush(batch);
  };

  const schedule = () => {
    if (rafId !== null || timerId !== null) return;
    if (requestFrame) {
      rafId = requestFrame(flush);
    }
    timerId = setTimer(flush, fallbackMs);
  };

  return {
    push(item: T) {
      queue.push(item);
      schedule();
    },
    flush,
    cancel() {
      clearHandles();
      queue = [];
    },
    pendingCount() {
      return queue.length;
    },
  };
}

/**
 * Unions two activity lists by seq (dedup) in ascending seq order.
 *
 * Fast path: when all incoming items have strictly ascending seq values greater
 * than the last item in `current`, appends directly without allocating a Map
 * or sorting. Falls back to Map deduplication + ascending seq sort otherwise.
 */
export function mergeBySeq(current: Activity[], incoming: Activity[]): Activity[] {
  if (!incoming.length) return current;
  let lastSeq = current.length ? current[current.length - 1].seq : -Infinity;
  let strictlyAscending = true;
  for (let i = 0; i < incoming.length; i++) {
    const seq = incoming[i].seq;
    if (!(seq > lastSeq)) {
      strictlyAscending = false;
      break;
    }
    lastSeq = seq;
  }
  if (strictlyAscending) {
    return current.length ? current.concat(incoming) : incoming.slice();
  }
  const bySeq = new Map<number, Activity>();
  for (const a of current) bySeq.set(a.seq, a);
  for (const a of incoming) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((p, q) => p.seq - q.seq);
}

export interface ActivitySessionState {
  items: Activity[];
  loaded: boolean;
  loading: boolean;
  loadingMore: boolean;
  hasMore: boolean;
  earliestSeq: number;
  unread: number;
  lastTs: string;
  error?: string;
}

export type ActivitySessionStore = Record<string, ActivitySessionState>;

export interface ApplyActivityBatchOptions {
  activeKey: string;
  atBottom: boolean;
  maxKeep: number;
  emptyState: () => ActivitySessionState;
  sessionKeyOf: (a: Activity) => string;
}

/**
 * Groups a batch of incoming SSE activities by session key and produces a
 * single updated SessionStore snapshot, preserving accounting tails for cold
 * sessions, MAX_KEEP trimming, unread counts, and lastTs.
 */
export function applyActivityBatch(
  prev: ActivitySessionStore,
  batch: Activity[],
  options: ApplyActivityBatchOptions,
): ActivitySessionStore {
  if (batch.length === 0) return prev;
  const { activeKey, atBottom, maxKeep, emptyState, sessionKeyOf } = options;

  const grouped = new Map<string, Activity[]>();
  for (const a of batch) {
    const k = sessionKeyOf(a);
    const list = grouped.get(k);
    if (list) list.push(a);
    else grouped.set(k, [a]);
  }

  const next: ActivitySessionStore = { ...prev };
  for (const [k, incoming] of grouped) {
    const cur = prev[k] ?? emptyState();
    const lastTs = incoming[incoming.length - 1].ts;

    // Cold, inactive sessions only keep a 4-item accounting tail for usage/result.
    if (!cur.loaded && !cur.loading && k !== activeKey) {
      const accountingIncoming = incoming.filter((a) => a.kind === "usage" || a.kind === "result");
      const accountingItems =
        accountingIncoming.length > 0 ? mergeBySeq(cur.items, accountingIncoming).slice(-4) : cur.items;
      next[k] = {
        ...cur,
        items: accountingItems,
        lastTs,
        unread: cur.unread + incoming.length,
      };
      continue;
    }

    let items = mergeBySeq(cur.items, incoming);
    let hasMore = cur.hasMore;
    let earliestSeq = cur.earliestSeq;
    const trimmable = k !== activeKey || atBottom;
    if (trimmable && items.length > maxKeep) {
      items = items.slice(items.length - maxKeep);
      hasMore = true;
      earliestSeq = items[0].seq;
    }
    const unread = k === activeKey ? 0 : cur.unread + incoming.length;
    next[k] = { ...cur, items, lastTs, unread, hasMore, earliestSeq };
  }

  return next;
}

export interface LogBufferState {
  lines: LogLine[];
  seenSeqs: ReadonlySet<number>;
}

/**
 * Creates a synchronized `{ lines, seenSeqs }` buffer state for LogsPage.
 */
export function createLogBufferState(initialLines: LogLine[] = []): LogBufferState {
  if (initialLines.length === 0) {
    return { lines: [], seenSeqs: new Set<number>() };
  }
  const seenSeqs = new Set<number>();
  const lines: LogLine[] = [];
  for (const line of initialLines) {
    if (seenSeqs.has(line.seq)) continue;
    seenSeqs.add(line.seq);
    lines.push(line);
  }
  return { lines, seenSeqs };
}

/**
 * Purely deduplicates incoming SSE log lines in O(1) time per line against
 * `prev.seenSeqs`, appends fresh lines, caps the buffer at `maxLive`, and
 * returns a new `{ lines, seenSeqs }` snapshot so lines and dedup state commit
 * atomically in React without mutating external Sets inside state updaters.
 */
export function appendLogLines(
  prev: LogBufferState,
  incoming: LogLine[],
  maxLive: number = MAX_LIVE_LOGS,
): LogBufferState {
  if (incoming.length === 0) return prev;
  const fresh: LogLine[] = [];
  const batchSeen = incoming.length > 1 ? new Set<number>() : null;
  for (const line of incoming) {
    if (prev.seenSeqs.has(line.seq) || batchSeen?.has(line.seq)) continue;
    batchSeen?.add(line.seq);
    fresh.push(line);
  }
  if (fresh.length === 0) return prev;

  const merged = prev.lines.length ? prev.lines.concat(fresh) : fresh.slice();
  if (merged.length <= maxLive) {
    const seenSeqs = new Set(prev.seenSeqs);
    for (const line of fresh) seenSeqs.add(line.seq);
    return { lines: merged, seenSeqs };
  }

  const dropCount = merged.length - maxLive;
  const lines = merged.slice(dropCount);
  if (dropCount >= prev.lines.length) {
    const seenSeqs = new Set<number>();
    for (const line of lines) seenSeqs.add(line.seq);
    return { lines, seenSeqs };
  }
  const seenSeqs = new Set(prev.seenSeqs);
  for (const line of fresh) seenSeqs.add(line.seq);
  for (let i = 0; i < dropCount; i++) {
    seenSeqs.delete(merged[i].seq);
  }
  return { lines, seenSeqs };
}

/**
 * Purely prepends older DB history rows with synthetic negative `seq` values,
 * deduplicates by `db_id`, caps at `maxHistory`, and returns a synchronized
 * `{ lines, seenSeqs }` snapshot without mutating external state.
 */
export function prependOlderLogLines(
  prev: LogBufferState,
  olderItems: LogLine[],
  maxHistory: number = MAX_HISTORY_LOGS,
): LogBufferState {
  if (olderItems.length === 0) return prev;
  const minSeq = prev.lines.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
  const older = olderItems.map((l, i) => ({
    ...l,
    seq: minSeq - olderItems.length + i,
  }));
  const merged = [...older, ...prev.lines];
  const seenDb = new Set<number>();
  const deduped = merged.filter((l) => {
    if (!l.db_id) return true;
    if (seenDb.has(l.db_id)) return false;
    seenDb.add(l.db_id);
    return true;
  });
  const lines = deduped.length > maxHistory ? deduped.slice(-maxHistory) : deduped;
  const seenSeqs = new Set<number>();
  for (const l of lines) seenSeqs.add(l.seq);
  return { lines, seenSeqs };
}
