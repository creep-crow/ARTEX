import { reconcilePendingRestoreIDs } from "./task-archive-restore.ts";
import { createVisibilityPoller } from "./visibility-poll.ts";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

function createFakeEnv(initialHidden = false) {
  let hidden = initialHidden;
  const listeners = new Set();
  const timers = new Map();
  let nextTimerId = 1;

  const doc = {
    get hidden() {
      return hidden;
    },
    addEventListener(type, listener) {
      if (type === "visibilitychange") listeners.add(listener);
    },
    removeEventListener(type, listener) {
      if (type === "visibilitychange") listeners.delete(listener);
    },
    setHidden(next) {
      hidden = next;
      for (const listener of [...listeners]) listener();
    },
    get listenerCount() {
      return listeners.size;
    },
  };

  const setIntervalFn = (fn, ms) => {
    const id = nextTimerId++;
    timers.set(id, { fn, ms });
    return id;
  };

  const clearIntervalFn = (id) => {
    timers.delete(id);
  };

  const tickAll = () => {
    for (const entry of [...timers.values()]) {
      entry.fn();
    }
  };

  return {
    doc,
    setIntervalFn,
    clearIntervalFn,
    tickAll,
    get activeTimerCount() {
      return timers.size;
    },
  };
}

function deferred() {
  let resolve;
  const promise = new Promise((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

test("overlapping slow promises do not fire concurrent requests", async () => {
  const env = createFakeEnv(false);
  let calls = 0;
  let active = 0;
  let maxConcurrent = 0;
  const pending = [];

  const poller = createVisibilityPoller(
    () => {
      calls += 1;
      active += 1;
      maxConcurrent = Math.max(maxConcurrent, active);
      const d = deferred();
      pending.push(() => {
        active -= 1;
        d.resolve();
      });
      return d.promise;
    },
    {
      intervalMs: 1000,
      enabled: true,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();
  assert.equal(calls, 1);

  // Multiple ticks while first request is still in flight must be skipped.
  env.tickAll();
  env.tickAll();
  env.tickAll();
  assert.equal(calls, 1);
  assert.equal(maxConcurrent, 1);

  // Resolve the first request; next tick should proceed.
  pending.shift()();
  await Promise.resolve();
  await Promise.resolve();

  env.tickAll();
  assert.equal(calls, 2);
  assert.equal(maxConcurrent, 1);

  pending.shift()();
  poller.dispose();
});

test("hidden tabs pause interval ticks and returning to visible triggers one catch-up call", async () => {
  const env = createFakeEnv(false);
  let calls = 0;

  const poller = createVisibilityPoller(
    async () => {
      calls += 1;
    },
    {
      intervalMs: 1000,
      enabled: true,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();
  assert.equal(calls, 1);
  assert.equal(env.activeTimerCount, 1);
  // Let the initial async callback settle before testing visibility transitions.
  await Promise.resolve();

  // Switch to hidden: timer is paused and ticks produce zero calls.
  env.doc.setHidden(true);
  assert.equal(env.activeTimerCount, 0);
  env.tickAll();
  env.tickAll();
  assert.equal(calls, 1);

  // Return to visible: fires exactly one catch-up call and restarts timer.
  env.doc.setHidden(false);
  assert.equal(calls, 2);
  assert.equal(env.activeTimerCount, 1);

  // Returning to visible again while the catch-up promise is still in flight does not overlap.
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(calls, 2);

  // Subsequent ticks resume normally once settled.
  await Promise.resolve();
  env.tickAll();
  assert.equal(calls, 3);

  poller.dispose();
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);
});

test("enabled: false stops interval ticks and visibility catch-up while keeping initial load and manual refresh", async () => {
  const env = createFakeEnv(false);
  let calls = 0;

  const poller = createVisibilityPoller(
    async () => {
      calls += 1;
    },
    {
      intervalMs: 1000,
      enabled: false,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();
  // Initial load still executes once for terminal tasks.
  assert.equal(calls, 1);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  // Visibility changes do not trigger catch-up calls when disabled.
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(calls, 1);

  // Manual refresh still works on terminal tasks.
  await poller.refresh();
  assert.equal(calls, 2);

  poller.dispose();
});

test("toggling enabled stops and resumes periodic polling without duplicating timers", async () => {
  const env = createFakeEnv(false);
  let calls = 0;

  const poller = createVisibilityPoller(
    async () => {
      calls += 1;
    },
    {
      intervalMs: 1000,
      enabled: true,
      immediate: false,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();
  assert.equal(calls, 0);
  assert.equal(env.activeTimerCount, 1);

  env.tickAll();
  assert.equal(calls, 1);

  // Transition to terminal (disabled): clears timer and listener.
  poller.setEnabled(false);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);
  env.tickAll();
  assert.equal(calls, 1);

  // Re-enabling restarts periodic polling.
  poller.setEnabled(true);
  assert.equal(env.activeTimerCount, 1);
  assert.equal(env.doc.listenerCount, 1);
  await Promise.resolve();
  env.tickAll();
  assert.equal(calls, 2);

  poller.dispose();
});

test("manual refresh overlapping an in-flight scheduled poll never lets the older response overwrite newer state", async () => {
  const env = createFakeEnv(false);
  const pending = [];
  let appliedState = null;

  const poller = createVisibilityPoller(
    async (ctx) => {
      const d = deferred();
      pending.push({ runId: ctx.runId, resolve: d.resolve });
      const value = await d.promise;
      if (ctx.isCurrent()) {
        appliedState = value;
      }
    },
    {
      intervalMs: 1000,
      enabled: true,
      immediate: false,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();

  // 1. Scheduled poll starts (run 1) and stays in flight.
  env.tickAll();
  assert.equal(pending.length, 1);
  const scheduledRun1 = pending.shift();

  // 2. Manual refresh runs concurrently (run 2) while run 1 is still in flight.
  const refreshPromise = poller.refresh();
  assert.equal(pending.length, 1);
  const manualRun2 = pending.shift();
  assert.ok(manualRun2.runId > scheduledRun1.runId);

  // Additional interval ticks while manual refresh is in flight must be skipped.
  env.tickAll();
  assert.equal(pending.length, 0);

  // 3. Newer manual refresh resolves first and updates state.
  manualRun2.resolve("newer-manual-state");
  await refreshPromise;
  assert.equal(appliedState, "newer-manual-state");

  // 4. Older scheduled poll resolves later — must NOT overwrite newer state.
  scheduledRun1.resolve("stale-scheduled-state");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "newer-manual-state");

  // 5. Reverse resolution order: scheduled poll starts (run 3), manual refresh starts (run 4),
  //    run 3 resolves before run 4 — run 3 is already superseded and must not flash stale state.
  env.tickAll();
  const scheduledRun3 = pending.shift();
  const refreshPromise2 = poller.refresh();
  const manualRun4 = pending.shift();

  scheduledRun3.resolve("superseded-scheduled-state");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "newer-manual-state");

  manualRun4.resolve("latest-manual-state");
  await refreshPromise2;
  assert.equal(appliedState, "latest-manual-state");

  poller.dispose();
});

test("switching tasks disposes the previous poller so late responses never cross-contaminate the active task", async () => {
  const env = createFakeEnv(false);
  const pendingByTask = new Map();
  let activeTaskState = null;

  const createTaskPoller = (taskId) =>
    createVisibilityPoller(
      async (ctx) => {
        const d = deferred();
        pendingByTask.set(taskId, d.resolve);
        const result = await d.promise;
        if (ctx.isCurrent()) {
          activeTaskState = result;
        }
      },
      {
        intervalMs: 1000,
        enabled: true,
        immediate: true,
        document: env.doc,
        setIntervalFn: env.setIntervalFn,
        clearIntervalFn: env.clearIntervalFn,
      },
    );

  // Mount task-A: initial fetch is in flight.
  const pollerA = createTaskPoller("task-A");
  pollerA.start();
  assert.equal(pendingByTask.has("task-A"), true);

  // Switch to task-B (mirrors useVisibilityPoll resetKey change: dispose old poller, start new poller).
  pollerA.dispose();
  activeTaskState = null;
  const pollerB = createTaskPoller("task-B");
  pollerB.start();
  assert.equal(pendingByTask.has("task-B"), true);

  // Even if task-A resolves BEFORE task-B, its result must be discarded.
  pendingByTask.get("task-A")({ taskId: "task-A", status: "running" });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(activeTaskState, null);

  // Task-B resolves and populates state.
  pendingByTask.get("task-B")({ taskId: "task-B", status: "done" });
  await Promise.resolve();
  await Promise.resolve();
  assert.deepEqual(activeTaskState, { taskId: "task-B", status: "done" });

  // Switch again to task-C while task-B has an in-flight manual refresh, and resolve task-B AFTER task-C.
  const staleRefreshB = pollerB.refresh();
  pollerB.dispose();
  const pollerC = createTaskPoller("task-C");
  pollerC.start();

  pendingByTask.get("task-C")({ taskId: "task-C", status: "running" });
  await Promise.resolve();
  await Promise.resolve();
  assert.deepEqual(activeTaskState, { taskId: "task-C", status: "running" });

  pendingByTask.get("task-B")({ taskId: "task-B", status: "stale-after-switch" });
  await staleRefreshB;
  await Promise.resolve();
  assert.deepEqual(activeTaskState, { taskId: "task-C", status: "running" });

  pollerC.dispose();
});

test("reset-before-poller ordering commits all initial terminal-task metadata and discards stale responses on task switch", async () => {
  const env = createFakeEnv(false);
  let mounted = true;

  // Mirrors SessionsTab's ref-guarded state for tokenStats, chatStatus, and llmResolution.
  const refs = { tokenReqId: 0, chatStatusReqId: 0, llmResReqId: 0 };
  const state = { taskTokens: null, mainChatRunning: null, llmResolutions: null };
  const pending = { tokens: [], chatStatus: [], llmResolution: [] };

  const runTaskResetEffect = () => {
    refs.tokenReqId += 1;
    refs.chatStatusReqId += 1;
    refs.llmResReqId += 1;
    state.taskTokens = null;
    state.mainChatRunning = null;
    state.llmResolutions = null;
  };

  const createSessionPollers = (taskId, llmConfigKey) => {
    const tokenPoller = createVisibilityPoller(
      async (ctx) => {
        const reqId = ++refs.tokenReqId;
        const d = deferred();
        pending.tokens.push({ taskId, resolve: d.resolve });
        const total = await d.promise;
        if (!mounted || !ctx.isCurrent() || reqId !== refs.tokenReqId) return;
        state.taskTokens = total;
      },
      {
        intervalMs: 5000,
        enabled: false,
        immediate: true,
        document: env.doc,
        setIntervalFn: env.setIntervalFn,
        clearIntervalFn: env.clearIntervalFn,
      },
    );

    const chatStatusPoller = createVisibilityPoller(
      async (ctx) => {
        const reqId = ++refs.chatStatusReqId;
        const d = deferred();
        pending.chatStatus.push({ taskId, resolve: d.resolve });
        const running = await d.promise;
        if (mounted && ctx.isCurrent() && reqId === refs.chatStatusReqId) {
          state.mainChatRunning = running;
        }
      },
      {
        intervalMs: 2000,
        enabled: false,
        immediate: true,
        document: env.doc,
        setIntervalFn: env.setIntervalFn,
        clearIntervalFn: env.clearIntervalFn,
      },
    );

    const llmResPoller = createVisibilityPoller(
      async (ctx) => {
        const reqId = ++refs.llmResReqId;
        const d = deferred();
        pending.llmResolution.push({ taskId, llmConfigKey, resolve: d.resolve });
        const value = await d.promise;
        if (mounted && ctx.isCurrent() && reqId === refs.llmResReqId) {
          state.llmResolutions = value;
        }
      },
      {
        intervalMs: 10_000,
        enabled: false,
        immediate: true,
        document: env.doc,
        setIntervalFn: env.setIntervalFn,
        clearIntervalFn: env.clearIntervalFn,
      },
    );

    return {
      startAll() {
        tokenPoller.start();
        chatStatusPoller.start();
        llmResPoller.start();
      },
      disposeAll() {
        tokenPoller.dispose();
        chatStatusPoller.dispose();
        llmResPoller.dispose();
      },
      llmResPoller,
    };
  };

  // 1. Terminal task mount: reset effect runs BEFORE pollers start.
  runTaskResetEffect();
  const task1Pollers = createSessionPollers("task-1", "task-1:prof-1");
  task1Pollers.startAll();

  assert.equal(env.activeTimerCount, 0);
  assert.equal(pending.tokens.length, 1);
  assert.equal(pending.chatStatus.length, 1);
  assert.equal(pending.llmResolution.length, 1);

  // Resolve all three initial fetches without advancing any poll timers.
  pending.tokens.shift().resolve({ total_tokens: 1200 });
  pending.chatStatus.shift().resolve(false);
  pending.llmResolution.shift().resolve({ main: { name: "GPT-5" } });
  await Promise.resolve();
  await Promise.resolve();

  assert.deepEqual(state.taskTokens, { total_tokens: 1200 });
  assert.equal(state.mainChatRunning, false);
  assert.deepEqual(state.llmResolutions, { main: { name: "GPT-5" } });

  // 2. Task switch while new requests for task-1 are still in flight (e.g. manual refresh).
  void task1Pollers.llmResPoller.refresh();
  const staleTask1Llm = pending.llmResolution.shift();

  // Switch to task-2: dispose old pollers, run reset effect first, then start task-2 pollers.
  task1Pollers.disposeAll();
  runTaskResetEffect();
  assert.equal(state.taskTokens, null);
  assert.equal(state.mainChatRunning, null);
  assert.equal(state.llmResolutions, null);

  const task2Pollers = createSessionPollers("task-2", "task-2:prof-2");
  task2Pollers.startAll();
  assert.equal(env.activeTimerCount, 0);

  // Stale task-1 response resolving before task-2 must be discarded.
  staleTask1Llm.resolve({ main: { name: "Stale-Task-1" } });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(state.llmResolutions, null);

  // Task-2 initial responses resolve and commit.
  pending.tokens.shift().resolve({ total_tokens: 4500 });
  pending.chatStatus.shift().resolve(true);
  pending.llmResolution.shift().resolve({ main: { name: "Claude-4" } });
  await Promise.resolve();
  await Promise.resolve();

  assert.deepEqual(state.taskTokens, { total_tokens: 4500 });
  assert.equal(state.mainChatRunning, true);
  assert.deepEqual(state.llmResolutions, { main: { name: "Claude-4" } });

  // 3. Switching to task-3 while task-2 has in-flight fetches: resolve task-3 first, then late task-2.
  const task2InFlightTokens = createVisibilityPoller(
    async (ctx) => {
      const reqId = ++refs.tokenReqId;
      const d = deferred();
      pending.tokens.push({ taskId: "task-2-late", resolve: d.resolve });
      const total = await d.promise;
      if (!mounted || !ctx.isCurrent() || reqId !== refs.tokenReqId) return;
      state.taskTokens = total;
    },
    {
      intervalMs: 5000,
      enabled: false,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );
  task2InFlightTokens.start();
  const lateTask2TokenReq = pending.tokens.shift();

  task2Pollers.disposeAll();
  task2InFlightTokens.dispose();
  runTaskResetEffect();

  const task3Pollers = createSessionPollers("task-3", "task-3:prof-3");
  task3Pollers.startAll();

  pending.tokens.shift().resolve({ total_tokens: 9999 });
  pending.chatStatus.shift().resolve(false);
  pending.llmResolution.shift().resolve({ main: { name: "Gemini-2.5" } });
  await Promise.resolve();
  await Promise.resolve();

  // Late task-2 response resolves after task-3 committed and must not overwrite task-3.
  lateTask2TokenReq.resolve({ total_tokens: 4500 });
  await Promise.resolve();
  await Promise.resolve();

  assert.deepEqual(state.taskTokens, { total_tokens: 9999 });
  assert.equal(state.mainChatRunning, false);
  assert.deepEqual(state.llmResolutions, { main: { name: "Gemini-2.5" } });

  mounted = false;
  task3Pollers.disposeAll();
});

test("before-and-after comparison: createVisibilityPoller eliminates hidden-tab traffic and slow-request overlap vs raw setInterval", async () => {
  // Baseline ("before"): raw setInterval keeps firing while hidden and piles up slow requests.
  const rawEnv = createFakeEnv(false);
  let rawCalls = 0;
  let rawHiddenCalls = 0;
  let rawActive = 0;
  let rawMaxConcurrent = 0;
  const rawPending = [];

  const runRaw = () => {
    rawCalls += 1;
    if (rawEnv.doc.hidden) rawHiddenCalls += 1;
    rawActive += 1;
    rawMaxConcurrent = Math.max(rawMaxConcurrent, rawActive);
    const d = deferred();
    rawPending.push(() => {
      rawActive -= 1;
      d.resolve();
    });
    return d.promise;
  };

  void runRaw();
  const rawTimer = rawEnv.setIntervalFn(() => void runRaw(), 2000);
  rawEnv.tickAll();
  rawEnv.tickAll();
  rawEnv.doc.setHidden(true);
  rawEnv.tickAll();
  rawEnv.tickAll();
  rawEnv.tickAll();
  rawEnv.clearIntervalFn(rawTimer);
  while (rawPending.length > 0) rawPending.shift()();

  assert.equal(rawCalls, 6);
  assert.equal(rawHiddenCalls, 3);
  assert.equal(rawMaxConcurrent, 6);

  // Migrated ("after"): createVisibilityPoller sends 0 hidden calls and never overlaps slow requests.
  const pollEnv = createFakeEnv(false);
  let pollCalls = 0;
  let pollHiddenCalls = 0;
  let pollActive = 0;
  let pollMaxConcurrent = 0;
  const pollPending = [];

  const poller = createVisibilityPoller(
    async () => {
      pollCalls += 1;
      if (pollEnv.doc.hidden) pollHiddenCalls += 1;
      pollActive += 1;
      pollMaxConcurrent = Math.max(pollMaxConcurrent, pollActive);
      const d = deferred();
      pollPending.push(() => {
        pollActive -= 1;
        d.resolve();
      });
      await d.promise;
    },
    {
      intervalMs: 2000,
      enabled: true,
      immediate: true,
      document: pollEnv.doc,
      setIntervalFn: pollEnv.setIntervalFn,
      clearIntervalFn: pollEnv.clearIntervalFn,
    },
  );

  poller.start();
  // Ticks while first slow promise is pending must be skipped.
  pollEnv.tickAll();
  pollEnv.tickAll();
  assert.equal(pollCalls, 1);
  assert.equal(pollMaxConcurrent, 1);

  // Settle first request, then hide the tab: ticks while hidden must send zero requests.
  pollPending.shift()();
  await Promise.resolve();
  await Promise.resolve();

  pollEnv.doc.setHidden(true);
  assert.equal(pollEnv.activeTimerCount, 0);
  pollEnv.tickAll();
  pollEnv.tickAll();
  pollEnv.tickAll();
  assert.equal(pollHiddenCalls, 0);
  assert.equal(pollCalls, 1);

  // Returning to visible triggers exactly one catch-up request.
  pollEnv.doc.setHidden(false);
  assert.equal(pollCalls, 2);
  assert.equal(pollMaxConcurrent, 1);

  pollPending.shift()();
  poller.dispose();
});

test("idle disablement keeps archive and LLM pool pollers silent until work becomes active", async () => {
  // TaskArchivesPanel pattern: immediate: true, enabled: false when all archives are idle.
  const archiveEnv = createFakeEnv(false);
  let archiveCalls = 0;
  const archivePoller = createVisibilityPoller(
    async () => {
      archiveCalls += 1;
    },
    {
      intervalMs: 2000,
      enabled: false,
      immediate: true,
      document: archiveEnv.doc,
      setIntervalFn: archiveEnv.setIntervalFn,
      clearIntervalFn: archiveEnv.clearIntervalFn,
    },
  );

  archivePoller.start();
  await Promise.resolve();
  assert.equal(archiveCalls, 1);
  assert.equal(archiveEnv.activeTimerCount, 0);

  // Idle visibility transitions and ticks emit zero periodic requests.
  archiveEnv.doc.setHidden(true);
  archiveEnv.doc.setHidden(false);
  archiveEnv.tickAll();
  assert.equal(archiveCalls, 1);

  // An archive enters a processing state or restore is queued -> polling activates.
  archivePoller.setEnabled(true);
  assert.equal(archiveEnv.activeTimerCount, 1);
  archiveEnv.tickAll();
  await Promise.resolve();
  assert.equal(archiveCalls, 2);

  // Processing completes -> polling stops immediately.
  archivePoller.setEnabled(false);
  assert.equal(archiveEnv.activeTimerCount, 0);
  archiveEnv.tickAll();
  assert.equal(archiveCalls, 2);
  archivePoller.dispose();

  // PoolSheet pattern: immediate: false, enabled only when drawer is open + pool enabled + member unhealthy.
  const poolEnv = createFakeEnv(false);
  let poolCalls = 0;
  const poolPoller = createVisibilityPoller(
    async () => {
      poolCalls += 1;
    },
    {
      intervalMs: 10_000,
      enabled: false,
      immediate: false,
      document: poolEnv.doc,
      setIntervalFn: poolEnv.setIntervalFn,
      clearIntervalFn: poolEnv.clearIntervalFn,
    },
  );

  poolPoller.start();
  assert.equal(poolCalls, 0);
  assert.equal(poolEnv.activeTimerCount, 0);

  // Drawer opens with unhealthy member.
  poolPoller.setEnabled(true);
  assert.equal(poolCalls, 0);
  assert.equal(poolEnv.activeTimerCount, 1);
  poolEnv.tickAll();
  await Promise.resolve();
  assert.equal(poolCalls, 1);

  // Tab hidden while drawer is open pauses ticks.
  poolEnv.doc.setHidden(true);
  assert.equal(poolEnv.activeTimerCount, 0);
  poolEnv.tickAll();
  assert.equal(poolCalls, 1);

  // Drawer closes or all members become healthy.
  poolPoller.setEnabled(false);
  poolEnv.doc.setHidden(false);
  assert.equal(poolCalls, 1);
  assert.equal(poolEnv.activeTimerCount, 0);
  poolPoller.dispose();
});

test("composite async batches (traffic + hosts, grouped findings 1 + K) do not overlap while any request is in flight", async () => {
  const env = createFakeEnv(false);
  let batchCount = 0;
  let currentBatch = null;

  const poller = createVisibilityPoller(
    async () => {
      batchCount += 1;
      const groupsReq = deferred();
      const expanded1 = deferred();
      const expanded2 = deferred();
      currentBatch = { groupsReq, expanded1, expanded2 };
      await Promise.allSettled([groupsReq.promise, expanded1.promise, expanded2.promise]);
    },
    {
      intervalMs: 5000,
      enabled: true,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  poller.start();
  assert.equal(batchCount, 1);

  // Even after the group header request resolves, still-pending expanded-group requests block the next batch.
  currentBatch.groupsReq.resolve();
  await Promise.resolve();
  env.tickAll();
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(batchCount, 1);

  // Resolving all remaining promises in the batch allows the next tick to fire.
  currentBatch.expanded1.resolve();
  currentBatch.expanded2.resolve();
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();

  env.tickAll();
  assert.equal(batchCount, 2);

  currentBatch.groupsReq.resolve();
  currentBatch.expanded1.resolve();
  currentBatch.expanded2.resolve();
  poller.dispose();
});

test("regression: all seven migrated views use useVisibilityPoll with zero raw setInterval API pollers", () => {
  const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

  const migratedFiles = [
    {
      relPath: "src/app/(main)/function/tasks/page.tsx",
      allowedSetIntervalPatterns: [/setNowSec\(Math\.floor\(Date\.now\(\) \/ 1000\)\)/],
      requireTerminalGuard: false,
    },
    {
      relPath: "src/app/(main)/function/traffic/page.tsx",
      allowedSetIntervalPatterns: [],
      requireTerminalGuard: false,
    },
    {
      relPath: "src/app/(main)/function/findings/page.tsx",
      allowedSetIntervalPatterns: [],
      requireTerminalGuard: false,
    },
    {
      relPath: "src/app/(main)/function/tasks/detail/_tabs/assets-tab.tsx",
      allowedSetIntervalPatterns: [],
      requireTerminalGuard: true,
    },
    {
      relPath: "src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx",
      allowedSetIntervalPatterns: [],
      requireTerminalGuard: true,
    },
    {
      relPath: "src/app/(main)/function/tasks/detail/_tabs/broadcast-tab.tsx",
      allowedSetIntervalPatterns: [/setNow\(Date\.now\(\)\)/],
      requireTerminalGuard: true,
    },
    {
      relPath: "src/app/(main)/system/llm/page.tsx",
      allowedSetIntervalPatterns: [],
      requireTerminalGuard: false,
    },
  ];

  for (const entry of migratedFiles) {
    const absPath = path.join(webRoot, entry.relPath);
    const source = fs.readFileSync(absPath, "utf8");

    assert.match(
      source,
      /from ["']@\/hooks\/use-visibility-poll["']/,
      `${entry.relPath} must import useVisibilityPoll`,
    );
    assert.match(source, /\buseVisibilityPoll\s*\(/, `${entry.relPath} must call useVisibilityPoll`);

    if (entry.requireTerminalGuard) {
      assert.match(source, /\buseTaskDetail\s*\(/, `${entry.relPath} must read task state via useTaskDetail`);
      assert.match(source, /\bisTerminal\b/, `${entry.relPath} must guard polling with isTerminal`);
      assert.match(
        source,
        /\brefreshOnDisable\s*:/,
        `${entry.relPath} must trigger a final refresh when entering terminal state`,
      );
    }

    if (entry.relPath.endsWith("broadcast-tab.tsx")) {
      assert.match(
        source,
        /const\s*\{\s*refresh\s*:\s*refreshBroadcast\s*\}\s*=\s*useVisibilityPoll\s*\(/,
        `${entry.relPath} must capture refresh from useVisibilityPoll for terminal resume`,
      );
      assert.match(
        source,
        /if\s*\(\s*!wasLive\s*&&\s*live\s*&&\s*isTerminal\s*\)\s*\{\s*void\s+refreshBroadcast\(\)\s*;\s*\}/,
        `${entry.relPath} must trigger a one-shot refresh when resuming auto-refresh on a terminal task`,
      );
    }

    const lines = source.split(/\r?\n/);
    const disallowed = [];
    lines.forEach((line, index) => {
      if (!/\bsetInterval\s*\(/.test(line)) return;
      const allowed = entry.allowedSetIntervalPatterns.some((pattern) => pattern.test(line));
      if (!allowed) {
        disallowed.push(`${entry.relPath}:${index + 1}: ${line.trim()}`);
      }
    });

    assert.deepEqual(
      disallowed,
      [],
      `Found raw setInterval API poller(s) in ${entry.relPath}:\n${disallowed.join("\n")}`,
    );
  }
});

test("refreshOnDisable invalidates in-flight polls on terminal transition, fetches final snapshot once, blocks late responses, and stops polling", async () => {
  const env = createFakeEnv(false);
  const pending = [];
  let appliedState = null;
  let totalCalls = 0;

  const poller = createVisibilityPoller(
    async (ctx) => {
      totalCalls += 1;
      const d = deferred();
      pending.push({ runId: ctx.runId, resolve: d.resolve });
      const value = await d.promise;
      if (ctx.isCurrent()) {
        appliedState = value;
      }
    },
    {
      intervalMs: 10_000,
      enabled: true,
      immediate: true,
      refreshOnDisable: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  // 1. Initial load while task is running.
  poller.start();
  assert.equal(totalCalls, 1);
  assert.equal(env.activeTimerCount, 1);
  pending.shift().resolve("snapshot-v1");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "snapshot-v1");

  // 2. Periodic poll starts (run 2) and stays in flight when parent marks task terminal.
  env.tickAll();
  assert.equal(totalCalls, 2);
  const inFlightPoll = pending.shift();

  // Transition to terminal: stops timers/listeners, invalidates run 2, and launches final fetch (run 3).
  poller.setEnabled(false);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);
  assert.equal(totalCalls, 3);
  const finalFetch = pending.shift();
  assert.ok(finalFetch.runId > inFlightPoll.runId);

  // Final fetch resolves first and commits final snapshot.
  finalFetch.resolve("final-snapshot-v2");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "final-snapshot-v2");

  // Late response from pre-terminal poll resolves afterward and MUST NOT overwrite final snapshot.
  inFlightPoll.resolve("stale-snapshot-v1.5");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "final-snapshot-v2");

  // Subsequent ticks and visibility transitions emit zero further requests.
  env.tickAll();
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(totalCalls, 3);

  // 3. Reverse resolution order: re-enable, start a poll, disable with refreshOnDisable,
  //    resolve the older poll before the final fetch — older poll is already invalidated.
  poller.setEnabled(true);
  env.tickAll();
  const supersededPoll = pending.shift();
  poller.setEnabled(false);
  const finalFetch2 = pending.shift();

  supersededPoll.resolve("superseded-stale");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "final-snapshot-v2");

  finalFetch2.resolve("final-snapshot-v3");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedState, "final-snapshot-v3");
  assert.equal(env.activeTimerCount, 0);

  // 4. Manual pause override (BroadcastTab: refreshOnDisable: false when pausing, true on terminal).
  poller.setEnabled(true);
  const callsBeforePause = totalCalls;
  poller.setEnabled(false, { refreshOnDisable: false });
  assert.equal(totalCalls, callsBeforePause);
  assert.equal(env.activeTimerCount, 0);

  poller.dispose();

  // 5. Mounting an already-terminal task (enabled: false) runs only one initial fetch.
  const termEnv = createFakeEnv(false);
  let termCalls = 0;
  const termPoller = createVisibilityPoller(
    async () => {
      termCalls += 1;
    },
    {
      intervalMs: 10_000,
      enabled: false,
      immediate: true,
      refreshOnDisable: true,
      document: termEnv.doc,
      setIntervalFn: termEnv.setIntervalFn,
      clearIntervalFn: termEnv.clearIntervalFn,
    },
  );
  termPoller.start();
  termPoller.setEnabled(false, { refreshOnDisable: true });
  await Promise.resolve();
  assert.equal(termCalls, 1);
  assert.equal(termEnv.activeTimerCount, 0);
  termPoller.dispose();
});

test("reconcilePendingRestoreIDs removes restore_failed IDs and TaskArchivesPanel stops polling when no active archives remain", async () => {
  // Unit coverage for mixed settled states.
  const mixed = reconcilePendingRestoreIDs(
    [1, 2, 3, 4, 5],
    [
      { status: "fulfilled", value: { state: "restore_queued" } },
      { status: "fulfilled", value: { state: "restoring" } },
      { status: "fulfilled", value: { state: "restore_failed" } },
      { status: "rejected", reason: new Error("归档不存在") },
      { status: "rejected", reason: new Error("network timeout") },
    ],
  );
  assert.deepEqual(mixed.removedIDs, [3, 4]);
  assert.equal(mixed.restored, true);

  // End-to-end TaskArchivesPanel polling lifecycle when the only pending restore fails.
  const env = createFakeEnv(false);
  const ARCHIVE_PROCESSING_STATES = new Set([
    "archive_queued",
    "archiving",
    "restore_queued",
    "restoring",
    "delete_queued",
    "deleting",
  ]);
  const pendingRestoreIDs = new Set([42]);
  let pollCount = 0;
  let onChangedCalls = 0;
  let archiveState = "restoring";
  let poller;

  poller = createVisibilityPoller(
    async (ctx) => {
      pollCount += 1;
      const items = [{ id: 42, state: archiveState }];
      const pending = [...pendingRestoreIDs];
      if (pending.length > 0) {
        const states = await Promise.allSettled(pending.map(async () => ({ state: archiveState })));
        if (!ctx.isCurrent()) return;
        const { removedIDs, restored } = reconcilePendingRestoreIDs(pending, states);
        for (const id of removedIDs) {
          pendingRestoreIDs.delete(id);
        }
        if (restored) onChangedCalls += 1;
      }
      const hasActiveArchives =
        items.some((archive) => ARCHIVE_PROCESSING_STATES.has(archive.state)) || pendingRestoreIDs.size > 0;
      poller.setEnabled(hasActiveArchives);
    },
    {
      intervalMs: 2_000,
      enabled: true,
      immediate: true,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  // Poll 1: still restoring -> ID stays pending and timer remains active.
  poller.start();
  await new Promise((r) => setImmediate(r));
  assert.equal(pollCount, 1);
  assert.equal(pendingRestoreIDs.has(42), true);
  assert.equal(env.activeTimerCount, 1);

  // Poll 2: restore fails -> fulfilled with `restore_failed`, ID removed, no active archives, polling stops.
  archiveState = "restore_failed";
  env.tickAll();
  await new Promise((r) => setImmediate(r));
  assert.equal(pollCount, 2);
  assert.equal(pendingRestoreIDs.size, 0);
  assert.equal(onChangedCalls, 0);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  // No further periodic or visibility-return polls fire once failed with no active items.
  env.tickAll();
  env.tickAll();
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(pollCount, 2);

  poller.dispose();
});

test("BroadcastTab pause -> terminal -> resume refreshes exactly once, rejects late stale response, and keeps periodic polling off", async () => {
  const env = createFakeEnv(false);
  const pending = [];
  let appliedSnapshot = null;
  let totalCalls = 0;

  // Mirrors BroadcastTab state transitions: live + isTerminal + prevLiveRef.
  let live = true;
  let isTerminal = false;
  let prevLive = live;

  const poller = createVisibilityPoller(
    async (ctx) => {
      totalCalls += 1;
      const d = deferred();
      pending.push({ runId: ctx.runId, resolve: d.resolve });
      const value = await d.promise;
      if (ctx.isCurrent()) {
        appliedSnapshot = value;
      }
    },
    {
      intervalMs: 8_000,
      enabled: live && !isTerminal,
      immediate: true,
      refreshOnDisable: isTerminal,
      document: env.doc,
      setIntervalFn: env.setIntervalFn,
      clearIntervalFn: env.clearIntervalFn,
    },
  );

  const syncBroadcastEffects = () => {
    poller.setEnabled(live && !isTerminal, { refreshOnDisable: isTerminal });
    const wasLive = prevLive;
    prevLive = live;
    if (!wasLive && live && isTerminal) {
      void poller.refresh();
    }
  };

  // 1. Running task mounts with live=true, initial load completes.
  poller.start();
  assert.equal(totalCalls, 1);
  assert.equal(env.activeTimerCount, 1);
  pending.shift().resolve("broadcast-v1");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedSnapshot, "broadcast-v1");

  // 2. A periodic poll starts (run 2) and is still in flight when user pauses auto-refresh.
  env.tickAll();
  assert.equal(totalCalls, 2);
  const prePauseInFlight = pending.shift();

  // User clicks "暂停自动刷新" while task is still running.
  live = false;
  syncBroadcastEffects();
  assert.equal(totalCalls, 2);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  // 3. Task produces new broadcast items and enters terminal state while paused.
  isTerminal = true;
  syncBroadcastEffects();
  assert.equal(totalCalls, 2);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  // 4. User clicks "恢复自动刷新" on the now-terminal task -> triggers exactly ONE manual refresh.
  live = true;
  syncBroadcastEffects();
  assert.equal(totalCalls, 3);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  const resumedFinalFetch = pending.shift();
  assert.ok(resumedFinalFetch.runId > prePauseInFlight.runId);

  // Final fetch commits first.
  resumedFinalFetch.resolve("broadcast-final");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedSnapshot, "broadcast-final");

  // 5. Late stale response from pre-pause in-flight poll resolves afterward and MUST NOT overwrite final snapshot.
  prePauseInFlight.resolve("broadcast-stale-pre-pause");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(appliedSnapshot, "broadcast-final");

  // Periodic ticks and visibility changes emit zero additional requests.
  env.tickAll();
  env.tickAll();
  env.doc.setHidden(true);
  env.doc.setHidden(false);
  assert.equal(totalCalls, 3);
  assert.equal(env.activeTimerCount, 0);
  assert.equal(env.doc.listenerCount, 0);

  // Pausing again on the terminal task does NOT trigger another refresh.
  live = false;
  syncBroadcastEffects();
  assert.equal(totalCalls, 3);
  assert.equal(env.activeTimerCount, 0);

  poller.dispose();
});
