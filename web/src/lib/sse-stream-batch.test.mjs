import {
  appendLogLines,
  applyActivityBatch,
  createFrameBatcher,
  createLogBufferState,
  MAX_HISTORY_LOGS,
  MAX_LIVE_LOGS,
  mergeBySeq,
  prependOlderLogLines,
} from "./sse-stream-batch.ts";
import assert from "node:assert/strict";
import test from "node:test";

function originalMergeBySeq(current, incoming) {
  if (!incoming.length) return current;
  const bySeq = new Map();
  for (const a of current) bySeq.set(a.seq, a);
  for (const a of incoming) bySeq.set(a.seq, a);
  return [...bySeq.values()].sort((p, q) => p.seq - q.seq);
}

const makeActivity = (seq, extra = {}) => ({
  seq,
  kind: "tool_use",
  worker: "work#1",
  intent_id: "42",
  ts: `2026-12-21T00:00:${String(seq % 60).padStart(2, "0")}Z`,
  summary: `event-${seq}`,
  ...extra,
});

const makeLog = (seq, extra = {}) => ({
  seq,
  ts: "2026-12-21T00:00:00Z",
  level: "info",
  tag: "engine",
  text: `line-${seq}`,
  ...extra,
});

const emptySessionState = () => ({
  items: [],
  loaded: false,
  loading: false,
  loadingMore: false,
  hasMore: false,
  earliestSeq: 0,
  unread: 0,
  lastTs: "",
});

const sessionKeyOf = (a) => {
  if (a.worker === "system" || a.kind === "llm_switch" || a.kind === "llm_failover") return "system";
  if (a.worker === "mainagent") return `main:${a.main_seg ?? 0}`;
  if (a.worker === "planner") return "plan";
  if (a.intent_id) return `intent:${a.intent_id}`;
  return "unknown";
};

test("mergeBySeq fast-path appends strictly monotonic batches without mutating inputs", () => {
  const current = Object.freeze([makeActivity(1), makeActivity(2)]);
  const incoming = Object.freeze([makeActivity(3), makeActivity(4), makeActivity(5)]);

  const merged = mergeBySeq(current, incoming);
  assert.deepEqual(
    merged.map((a) => a.seq),
    [1, 2, 3, 4, 5],
  );
  assert.deepEqual(merged, originalMergeBySeq(current, incoming));
  assert.equal(current.length, 2);
  assert.equal(incoming.length, 3);

  // Empty current fast-path returns a copy of strictly ascending incoming.
  const fromEmpty = mergeBySeq([], incoming);
  assert.deepEqual(fromEmpty, incoming);
  assert.notEqual(fromEmpty, incoming);

  // Empty incoming returns current reference directly.
  assert.equal(mergeBySeq(current, []), current);
});

test("mergeBySeq falls back to Map deduplication and ascending sort for out-of-order or duplicate seqs", () => {
  const current = [makeActivity(10), makeActivity(20), makeActivity(30)];
  const incoming = [
    makeActivity(25),
    makeActivity(20, { summary: "updated-20" }),
    makeActivity(5),
    makeActivity(30, { summary: "updated-30" }),
    makeActivity(35),
  ];

  const merged = mergeBySeq(current, incoming);
  const expected = originalMergeBySeq(current, incoming);
  assert.deepEqual(merged, expected);
  assert.deepEqual(
    merged.map((a) => a.seq),
    [5, 10, 20, 25, 30, 35],
  );
  assert.equal(merged.find((a) => a.seq === 20).summary, "updated-20");
  assert.equal(merged.find((a) => a.seq === 30).summary, "updated-30");

  // Duplicate inside incoming batch alone also triggers fallback.
  const dupIncoming = [makeActivity(31), makeActivity(32), makeActivity(32, { summary: "latest-32" })];
  assert.deepEqual(mergeBySeq(current, dupIncoming), originalMergeBySeq(current, dupIncoming));
});

test("mergeBySeq matches original implementation across mixed monotonic and out-of-order sequences", () => {
  let seed = 1337;
  const rand = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };

  let fastState = [];
  let origState = [];
  let nextSeq = 1;

  for (let round = 0; round < 100; round++) {
    const batchSize = 1 + Math.floor(rand() * 12);
    const batch = [];
    const monotonic = rand() > 0.35;
    for (let i = 0; i < batchSize; i++) {
      const seq = monotonic ? nextSeq++ : Math.max(1, nextSeq - Math.floor(rand() * 30));
      batch.push(makeActivity(seq, { summary: `r${round}-i${i}` }));
    }
    fastState = mergeBySeq(fastState, batch);
    origState = originalMergeBySeq(origState, batch);
    assert.deepEqual(fastState, origState);
  }
});

test("applyActivityBatch groups by session, preserves unread/lastTs, accounting tail, and MAX_KEEP trimming", () => {
  const initialStore = {
    "main:0": { ...emptySessionState(), loaded: true, items: [makeActivity(1, { worker: "mainagent", main_seg: 0 })] },
    "intent:10": { ...emptySessionState(), loaded: true, items: [makeActivity(2, { intent_id: "10" })] },
  };

  const batch = [
    // Active session (main:0) -> unread stays 0
    makeActivity(3, { worker: "mainagent", main_seg: 0, ts: "2026-12-21T00:01:00Z" }),
    makeActivity(4, { worker: "mainagent", main_seg: 0, ts: "2026-12-21T00:01:01Z" }),
    // Loaded inactive session (intent:10) -> unread increments by 2
    makeActivity(5, { intent_id: "10", ts: "2026-12-21T00:01:02Z" }),
    makeActivity(6, { intent_id: "10", ts: "2026-12-21T00:01:03Z" }),
    // Cold unloaded inactive session (intent:99) -> keeps only last 4 usage/result items
    makeActivity(7, { intent_id: "99", kind: "tool_use", ts: "2026-12-21T00:01:04Z" }),
    makeActivity(8, { intent_id: "99", kind: "usage", ts: "2026-12-21T00:01:05Z" }),
    makeActivity(9, { intent_id: "99", kind: "result", ts: "2026-12-21T00:01:06Z" }),
    makeActivity(10, { intent_id: "99", kind: "usage", ts: "2026-12-21T00:01:07Z" }),
    makeActivity(11, { intent_id: "99", kind: "result", ts: "2026-12-21T00:01:08Z" }),
    makeActivity(12, { intent_id: "99", kind: "usage", ts: "2026-12-21T00:01:09Z" }),
  ];

  const next = applyActivityBatch(initialStore, batch, {
    activeKey: "main:0",
    atBottom: true,
    maxKeep: 3,
    emptyState: emptySessionState,
    sessionKeyOf,
  });

  // Active session was trimmed to maxKeep=3 only if > 3; here length is 3 so no trim.
  assert.deepEqual(
    next["main:0"].items.map((a) => a.seq),
    [1, 3, 4],
  );
  assert.equal(next["main:0"].unread, 0);
  assert.equal(next["main:0"].lastTs, "2026-12-21T00:01:01Z");
  assert.equal(next["main:0"].hasMore, false);

  // Loaded inactive session
  assert.deepEqual(
    next["intent:10"].items.map((a) => a.seq),
    [2, 5, 6],
  );
  assert.equal(next["intent:10"].unread, 2);
  assert.equal(next["intent:10"].lastTs, "2026-12-21T00:01:03Z");

  // Cold unloaded session: 6 frames total -> unread=6, 4-item accounting tail of usage/result
  assert.deepEqual(
    next["intent:99"].items.map((a) => a.seq),
    [9, 10, 11, 12],
  );
  assert.equal(next["intent:99"].unread, 6);
  assert.equal(next["intent:99"].lastTs, "2026-12-21T00:01:09Z");

  // Exceeding maxKeep when atBottom=true trims active session and sets hasMore + earliestSeq.
  const trimmed = applyActivityBatch(
    next,
    [makeActivity(13, { worker: "mainagent", main_seg: 0 }), makeActivity(14, { worker: "mainagent", main_seg: 0 })],
    {
      activeKey: "main:0",
      atBottom: true,
      maxKeep: 3,
      emptyState: emptySessionState,
      sessionKeyOf,
    },
  );
  assert.deepEqual(
    trimmed["main:0"].items.map((a) => a.seq),
    [4, 13, 14],
  );
  assert.equal(trimmed["main:0"].hasMore, true);
  assert.equal(trimmed["main:0"].earliestSeq, 4);

  // Exceeding maxKeep when user is scrolled up (atBottom=false) on active session must NOT trim.
  const untrimmed = applyActivityBatch(
    next,
    [makeActivity(13, { worker: "mainagent", main_seg: 0 }), makeActivity(14, { worker: "mainagent", main_seg: 0 })],
    {
      activeKey: "main:0",
      atBottom: false,
      maxKeep: 3,
      emptyState: emptySessionState,
      sessionKeyOf,
    },
  );
  assert.deepEqual(
    untrimmed["main:0"].items.map((a) => a.seq),
    [1, 3, 4, 13, 14],
  );
  assert.equal(untrimmed["main:0"].hasMore, false);
});

test("LogsPage batch ingestion deduplicates with Set<number>, evicts at 3,000, and resets on Clear", () => {
  let state = createLogBufferState();

  // Duplicate frames within and across batches are ignored.
  state = appendLogLines(state, [makeLog(1), makeLog(2), makeLog(2), makeLog(3)]);
  assert.deepEqual(
    state.lines.map((l) => l.seq),
    [1, 2, 3],
  );
  assert.deepEqual([...state.seenSeqs], [1, 2, 3]);

  // All-duplicate batch returns the exact same state reference (no unnecessary commit).
  const dupOnly = appendLogLines(state, [makeLog(2), makeLog(3)]);
  assert.equal(dupOnly, state);

  // StrictMode double-invocation of appendLogLines is pure and idempotent.
  const firstCall = appendLogLines(state, [makeLog(3), makeLog(4)]);
  const secondCall = appendLogLines(state, [makeLog(3), makeLog(4)]);
  assert.deepEqual(firstCall.lines, secondCall.lines);
  assert.deepEqual([...firstCall.seenSeqs], [...secondCall.seenSeqs]);
  // Original state snapshot is not mutated.
  assert.deepEqual([...state.seenSeqs], [1, 2, 3]);
  state = secondCall;
  assert.deepEqual(
    state.lines.map((l) => l.seq),
    [1, 2, 3, 4],
  );

  // Fill beyond MAX_LIVE_LOGS (3000) and verify dropped seqs are evicted from seenSeqs.
  const burst = [];
  for (let seq = 5; seq <= MAX_LIVE_LOGS + 25; seq++) {
    burst.push(makeLog(seq));
  }
  state = appendLogLines(state, burst);
  assert.equal(state.lines.length, MAX_LIVE_LOGS);
  assert.equal(state.lines[0].seq, 26);
  assert.equal(state.lines[state.lines.length - 1].seq, MAX_LIVE_LOGS + 25);
  assert.equal(state.seenSeqs.size, MAX_LIVE_LOGS);
  assert.equal(state.seenSeqs.has(1), false);
  assert.equal(state.seenSeqs.has(25), false);
  assert.equal(state.seenSeqs.has(26), true);

  // Evicted seq (e.g. 1) can be accepted again if replayed after eviction.
  const replayed = appendLogLines(state, [makeLog(1)]);
  assert.equal(replayed.lines[replayed.lines.length - 1].seq, 1);
  assert.equal(replayed.seenSeqs.has(1), true);

  // Clear resets both lines and seenSeqs atomically.
  state = createLogBufferState();
  state = appendLogLines(state, [makeLog(26), makeLog(27)]);
  assert.deepEqual(
    state.lines.map((l) => l.seq),
    [26, 27],
  );
  assert.deepEqual([...state.seenSeqs], [26, 27]);
});

test("prependOlderLogLines prepends synthetic negative seqs, deduplicates by db_id, and caps at 5,000", () => {
  const prev = createLogBufferState([makeLog(1, { db_id: 101 }), makeLog(2, { db_id: 102 })]);

  // Older history contains one overlapping db_id (101) and two older rows (99, 100).
  const older = [
    makeLog(0, { db_id: 99, text: "older-99" }),
    makeLog(0, { db_id: 100, text: "older-100" }),
    makeLog(0, { db_id: 101, text: "older-101-dup" }),
  ];

  // Verify purity and idempotency under StrictMode double-invoke.
  const first = prependOlderLogLines(prev, older);
  const second = prependOlderLogLines(prev, older);
  assert.deepEqual(first.lines, second.lines);
  assert.deepEqual([...first.seenSeqs], [...second.seenSeqs]);
  assert.deepEqual([...prev.seenSeqs], [1, 2]);
  assert.deepEqual(
    second.lines.map((l) => l.db_id),
    [99, 100, 101, 102],
  );
  // Synthetic negative seqs assigned below current min (0 -> -3, -2, -1; dup 101 kept earlier copy).
  assert.equal(second.lines[0].seq < 0, true);
  assert.equal(second.seenSeqs.size, second.lines.length);
  for (const l of second.lines) assert.equal(second.seenSeqs.has(l.seq), true);

  // Verify 5,000-line cap evicts oldest seqs from seenSeqs.
  const bigPrevLines = [];
  for (let i = 1; i <= 4900; i++) {
    bigPrevLines.push(makeLog(i, { db_id: 1000 + i }));
  }
  const bigPrev = createLogBufferState(bigPrevLines);
  const bigOlder = [];
  for (let i = 1; i <= 250; i++) {
    bigOlder.push(makeLog(0, { db_id: i }));
  }
  const capped = prependOlderLogLines(bigPrev, bigOlder);
  assert.equal(capped.lines.length, MAX_HISTORY_LOGS);
  assert.equal(capped.seenSeqs.size, MAX_HISTORY_LOGS);
  assert.equal(capped.lines[0].db_id, 151);
});

test("interleaved prependOlderLogLines and appendLogLines keep seenSeqs synchronized and reject duplicates", () => {
  // Initial state has seq=2.
  const initial = createLogBufferState([makeLog(2, { db_id: 2 })]);
  const olderHistory = [makeLog(0, { db_id: 1, text: "older-1" })];
  const liveBatch = [makeLog(3, { db_id: 3 })];

  // Order 1: prependOlderLogLines commits before queued appendLogLines(seq=3).
  const afterPrepend = prependOlderLogLines(initial, olderHistory);
  const afterInterleavedAppend = appendLogLines(afterPrepend, liveBatch);
  assert.deepEqual(
    afterInterleavedAppend.lines.map((l) => l.seq),
    [-1, 2, 3],
  );
  assert.deepEqual(
    [...afterInterleavedAppend.seenSeqs].sort((a, b) => a - b),
    [-1, 2, 3],
  );

  // Receiving seq=3 again must be rejected as a duplicate.
  const afterDup = appendLogLines(afterInterleavedAppend, [makeLog(3, { db_id: 3 })]);
  assert.equal(afterDup, afterInterleavedAppend);
  assert.deepEqual(
    afterDup.lines.map((l) => l.seq),
    [-1, 2, 3],
  );

  // Order 2: appendLogLines(seq=3) commits before prependOlderLogLines.
  const afterAppendFirst = appendLogLines(initial, liveBatch);
  const afterPrependSecond = prependOlderLogLines(afterAppendFirst, olderHistory);
  assert.deepEqual(
    afterPrependSecond.lines.map((l) => l.seq),
    [-1, 2, 3],
  );
  assert.deepEqual(
    [...afterPrependSecond.seenSeqs].sort((a, b) => a - b),
    [-1, 2, 3],
  );
  assert.equal(appendLogLines(afterPrependSecond, [makeLog(3, { db_id: 3 })]), afterPrependSecond);
});

test("createFrameBatcher batches pushes into a single rAF flush and supports 50ms fallback and cancel", () => {
  let rafCallback = null;
  let timerCallback = null;
  let canceledRaf = null;
  let clearedTimer = null;
  const flushed = [];

  const batcher = createFrameBatcher((batch) => flushed.push(batch), {
    fallbackMs: 50,
    requestFrame: (cb) => {
      rafCallback = cb;
      return 101;
    },
    cancelFrame: (id) => {
      canceledRaf = id;
    },
    setTimer: (cb) => {
      timerCallback = cb;
      return 202;
    },
    clearTimer: (id) => {
      clearedTimer = id;
    },
  });

  // Multiple pushes coalesce into one scheduled flush.
  batcher.push(1);
  batcher.push(2);
  batcher.push(3);
  assert.equal(batcher.pendingCount(), 3);
  assert.equal(flushed.length, 0);

  // rAF fires first -> flushes once and cancels fallback timer.
  rafCallback();
  assert.deepEqual(flushed, [[1, 2, 3]]);
  assert.equal(clearedTimer, 202);
  assert.equal(batcher.pendingCount(), 0);

  // Background tab: timer fires first -> flushes once and cancels rAF.
  canceledRaf = null;
  batcher.push(4);
  batcher.push(5);
  timerCallback();
  assert.deepEqual(flushed, [
    [1, 2, 3],
    [4, 5],
  ]);
  assert.equal(canceledRaf, 101);

  // cancel() discards queued frames and cancels both handles.
  canceledRaf = null;
  clearedTimer = null;
  batcher.push(6);
  batcher.cancel();
  assert.equal(batcher.pendingCount(), 0);
  assert.equal(canceledRaf, 101);
  assert.equal(clearedTimer, 202);
  assert.equal(flushed.length, 2);
});
