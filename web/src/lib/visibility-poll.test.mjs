import { createVisibilityPoller } from "./visibility-poll.ts";
import assert from "node:assert/strict";
import test from "node:test";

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
