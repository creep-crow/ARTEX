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
