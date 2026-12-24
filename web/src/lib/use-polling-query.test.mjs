import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(__dirname, "..");

// Lightweight synchronous React hook harness so we can execute the real
// usePollingQuery hook directly under Node's test runner without jsdom.
let currentHookIndex = 0;
let currentState = [];
let currentEffects = [];
let pendingEffects = [];
let scheduledRender = null;

const reactShim = {
  useState(initial) {
    const idx = currentHookIndex++;
    if (!(idx in currentState)) {
      currentState[idx] = typeof initial === "function" ? initial() : initial;
    }
    const setState = (action) => {
      const prev = currentState[idx];
      const next = typeof action === "function" ? action(prev) : action;
      if (!Object.is(prev, next)) {
        currentState[idx] = next;
        if (scheduledRender) scheduledRender();
      }
    };
    return [currentState[idx], setState];
  },
  useRef(initial) {
    const idx = currentHookIndex++;
    if (!(idx in currentState)) {
      currentState[idx] = { current: initial };
    }
    return currentState[idx];
  },
  useCallback(fn, deps) {
    const idx = currentHookIndex++;
    const prev = currentState[idx];
    if (!prev || !depsEqual(prev.deps, deps)) {
      currentState[idx] = { fn, deps };
    }
    return currentState[idx].fn;
  },
  useEffect(effect, deps) {
    const idx = currentHookIndex++;
    const prev = currentEffects[idx];
    if (!prev || !depsEqual(prev.deps, deps)) {
      pendingEffects.push({ idx, effect, deps });
    }
  },
};

function depsEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (!Object.is(a[i], b[i])) return false;
  }
  return true;
}

const reactShimUrl =
  "data:text/javascript,export default globalThis.__ARTEX_TEST_REACT_SHIM__;export const useState = globalThis.__ARTEX_TEST_REACT_SHIM__.useState;export const useRef = globalThis.__ARTEX_TEST_REACT_SHIM__.useRef;export const useCallback = globalThis.__ARTEX_TEST_REACT_SHIM__.useCallback;export const useEffect = globalThis.__ARTEX_TEST_REACT_SHIM__.useEffect;";
globalThis.__ARTEX_TEST_REACT_SHIM__ = reactShim;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "react") {
      return { url: reactShimUrl, shortCircuit: true };
    }
    if (specifier.startsWith("@/")) {
      const target = path.join(srcRoot, `${specifier.slice(2)}.ts`);
      return { url: pathToFileURL(target).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const { useAsyncQuery } = await import("../hooks/use-async-query.ts");
const { usePollingQuery } = await import("../hooks/use-polling-query.ts");

function createFakeBrowserEnv(initialHidden = false) {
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

  const origDocument = globalThis.document;
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;

  globalThis.document = doc;
  globalThis.setInterval = (fn, ms) => {
    const id = nextTimerId++;
    timers.set(id, { fn, ms });
    return id;
  };
  globalThis.clearInterval = (id) => {
    timers.delete(id);
  };

  return {
    doc,
    tickAll() {
      for (const entry of [...timers.values()]) {
        entry.fn();
      }
    },
    get activeTimerCount() {
      return timers.size;
    },
    restore() {
      globalThis.document = origDocument;
      globalThis.setInterval = origSetInterval;
      globalThis.clearInterval = origClearInterval;
    },
  };
}

function mountHook(renderFn) {
  let currentRenderFn = renderFn;
  currentState = [];
  currentEffects = [];
  pendingEffects = [];
  let latest;
  let dirty = false;

  const runRender = () => {
    dirty = false;
    currentHookIndex = 0;
    pendingEffects = [];
    latest = currentRenderFn();
    const toRun = pendingEffects;
    pendingEffects = [];
    for (const item of toRun) {
      const prev = currentEffects[item.idx];
      if (prev?.cleanup) prev.cleanup();
      const cleanup = item.effect();
      currentEffects[item.idx] = { deps: item.deps, cleanup: typeof cleanup === "function" ? cleanup : null };
    }
    if (dirty) runRender();
  };

  scheduledRender = () => {
    dirty = true;
  };

  runRender();

  return {
    get current() {
      if (dirty) runRender();
      return latest;
    },
    rerender(nextRenderFn) {
      if (nextRenderFn) currentRenderFn = nextRenderFn;
      runRender();
    },
    unmount() {
      scheduledRender = null;
      for (const entry of currentEffects) {
        if (entry?.cleanup) entry.cleanup();
      }
      currentEffects = [];
      currentState = [];
    },
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks() {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

test("usePollingQuery pauses polling when document.hidden is true and triggers one catch-up fetch when returning to visible", async () => {
  const env = createFakeBrowserEnv(false);
  let calls = 0;

  try {
    const fetcher = async () => {
      calls += 1;
      return { count: calls };
    };

    const hook = mountHook(() => usePollingQuery(fetcher, { intervalMs: 5000 }));
    await flushMicrotasks();

    assert.equal(calls, 1);
    assert.equal(hook.current.status, "ready");
    assert.deepEqual(hook.current.data, { count: 1 });
    assert.equal(env.activeTimerCount, 1);
    assert.equal(env.doc.listenerCount, 1);

    // Normal tick while visible.
    env.tickAll();
    await flushMicrotasks();
    assert.equal(calls, 2);
    assert.deepEqual(hook.current.data, { count: 2 });

    // Tab becomes hidden: interval stops and ticks trigger zero fetches.
    env.doc.setHidden(true);
    assert.equal(env.activeTimerCount, 0);
    env.tickAll();
    env.tickAll();
    await flushMicrotasks();
    assert.equal(calls, 2);

    // Tab becomes visible again: triggers exactly one catch-up fetch and restarts timer.
    env.doc.setHidden(false);
    await flushMicrotasks();
    assert.equal(calls, 3);
    assert.deepEqual(hook.current.data, { count: 3 });
    assert.equal(env.activeTimerCount, 1);

    // Subsequent tick resumes normal polling.
    env.tickAll();
    await flushMicrotasks();
    assert.equal(calls, 4);
    assert.deepEqual(hook.current.data, { count: 4 });

    // Unmount disposes timers and removes visibilitychange listener.
    hook.unmount();
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);
  } finally {
    env.restore();
  }
});

test("usePollingQuery preserves overlap prevention, resetKey reload, retry, and enabled: false", async () => {
  const env = createFakeBrowserEnv(false);
  const pending = [];
  let calls = 0;

  try {
    const fetcher = () => {
      calls += 1;
      const d = deferred();
      pending.push(d);
      return d.promise;
    };

    // enabled: false skips fetching and attaches no timers/listeners.
    let opts = { intervalMs: 5000, enabled: false, resetKey: "a" };
    const hook = mountHook(() => usePollingQuery(fetcher, opts));
    assert.equal(calls, 0);
    assert.equal(hook.current.status, "ready");
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    // Enable polling: runs initial fetch.
    opts = { intervalMs: 5000, enabled: true, resetKey: "a" };
    hook.rerender();
    assert.equal(calls, 1);
    assert.equal(hook.current.status, "loading");

    // While initial fetch is in flight, ticks and visibility return must not overlap.
    env.tickAll();
    env.doc.setHidden(true);
    env.doc.setHidden(false);
    assert.equal(calls, 1);

    // Manual retry forces an overlapping request and supersedes the stale one.
    hook.current.retry();
    assert.equal(calls, 2);

    pending[0].resolve("stale-initial");
    await flushMicrotasks();
    assert.equal(hook.current.data, null);

    pending[1].resolve("fresh-retry");
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.data, "fresh-retry");

    // Changing resetKey resets data and triggers a clean reload.
    opts = { intervalMs: 5000, enabled: true, resetKey: "b" };
    hook.rerender();
    assert.equal(calls, 3);
    assert.equal(hook.current.status, "loading");
    assert.equal(hook.current.data, null);

    pending[2].resolve("reloaded");
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.data, "reloaded");

    hook.unmount();
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);
  } finally {
    env.restore();
  }
});

test("switching views between mutually exclusive token queries fetches once without duplicating or re-fetching sibling queries", async () => {
  const env = createFakeBrowserEnv(false);
  let coreCalls = 0;
  let oldTokenCalls = 0;
  let newTokenCalls = 0;

  try {
    const fetchCore = async () => {
      coreCalls += 1;
      return { core: coreCalls };
    };
    const fetchOldTokens = async () => {
      oldTokenCalls += 1;
      return { old: oldTokenCalls };
    };
    const fetchNewTokens = async () => {
      newTokenCalls += 1;
      return { new: newTokenCalls };
    };

    let view = "old";
    const hook = mountHook(() => {
      const core = usePollingQuery(fetchCore, { intervalMs: 5000 });
      const oldTokens = usePollingQuery(fetchOldTokens, { intervalMs: 5000, enabled: view === "old" });
      const newTokens = usePollingQuery(fetchNewTokens, { intervalMs: 15000, enabled: view === "new" });
      return { core, oldTokens, newTokens };
    });
    await flushMicrotasks();

    assert.equal(coreCalls, 1);
    assert.equal(oldTokenCalls, 1);
    assert.equal(newTokenCalls, 0);
    assert.equal(env.activeTimerCount, 2);

    // Switch to "new" view: fetches newTokens exactly once, does not re-fetch core or oldTokens.
    view = "new";
    hook.rerender();
    await flushMicrotasks();
    assert.equal(coreCalls, 1);
    assert.equal(oldTokenCalls, 1);
    assert.equal(newTokenCalls, 1);
    assert.equal(env.activeTimerCount, 2);

    // Ticks and visibility catch-up only poll active queries (core + newTokens), never oldTokens.
    env.tickAll();
    await flushMicrotasks();
    assert.equal(coreCalls, 2);
    assert.equal(oldTokenCalls, 1);
    assert.equal(newTokenCalls, 2);

    env.doc.setHidden(true);
    env.tickAll();
    await flushMicrotasks();
    assert.equal(coreCalls, 2);
    assert.equal(oldTokenCalls, 1);
    assert.equal(newTokenCalls, 2);

    env.doc.setHidden(false);
    await flushMicrotasks();
    assert.equal(coreCalls, 3);
    assert.equal(oldTokenCalls, 1);
    assert.equal(newTokenCalls, 3);

    // Switch back to "old" view: fetches oldTokens once, stops newTokens, does not re-fetch core.
    view = "old";
    hook.rerender();
    await flushMicrotasks();
    assert.equal(coreCalls, 3);
    assert.equal(oldTokenCalls, 2);
    assert.equal(newTokenCalls, 3);

    env.tickAll();
    await flushMicrotasks();
    assert.equal(coreCalls, 4);
    assert.equal(oldTokenCalls, 3);
    assert.equal(newTokenCalls, 3);

    hook.unmount();
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);
  } finally {
    env.restore();
  }
});

test("useAsyncQuery loads once without timers or visibility listeners and supports enabled, resetKey, retry, and setData", async () => {
  const env = createFakeBrowserEnv(false);
  const pending = [];
  let calls = 0;

  try {
    const fetcher = () => {
      calls += 1;
      const d = deferred();
      pending.push(d);
      return d.promise;
    };

    // enabled: false skips initial fetch, ignores retry, and attaches zero timers/listeners.
    let opts = { enabled: false, resetKey: "a" };
    const hook = mountHook(() => useAsyncQuery(fetcher, opts));
    assert.equal(calls, 0);
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.data, null);
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    hook.current.retry();
    assert.equal(calls, 0);

    // Enabling runs initial fetch with zero timers and zero visibility listeners.
    opts = { enabled: true, resetKey: "a" };
    hook.rerender();
    assert.equal(calls, 1);
    assert.equal(hook.current.status, "loading");
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    // Ticks and visibility changes do not trigger additional fetches.
    env.tickAll();
    env.doc.setHidden(true);
    env.doc.setHidden(false);
    assert.equal(calls, 1);
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    // Retry while initial load is in flight overlaps and supersedes the stale request.
    hook.current.retry();
    assert.equal(calls, 2);

    pending[0].resolve({ id: "stale" });
    await flushMicrotasks();
    assert.equal(hook.current.data, null);
    assert.equal(hook.current.status, "loading");

    pending[1].resolve({ id: "first" });
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.deepEqual(hook.current.data, { id: "first" });
    assert.equal(hook.current.isRefreshing, false);
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    // setData supports both direct values and functional updaters.
    hook.current.setData({ id: "optimistic" });
    assert.deepEqual(hook.current.data, { id: "optimistic" });
    hook.current.setData((prev) => (prev ? { id: `${prev.id}-updated` } : null));
    assert.deepEqual(hook.current.data, { id: "optimistic-updated" });

    // retry when data exists enters isRefreshing without dropping existing data.
    hook.current.retry();
    assert.equal(calls, 3);
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.isRefreshing, true);
    assert.deepEqual(hook.current.data, { id: "optimistic-updated" });

    pending[2].resolve({ id: "refreshed" });
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.isRefreshing, false);
    assert.deepEqual(hook.current.data, { id: "refreshed" });

    // Changing resetKey resets data and triggers a clean reload with zero timers/listeners.
    opts = { enabled: true, resetKey: "b" };
    hook.rerender();
    assert.equal(calls, 4);
    assert.equal(hook.current.status, "loading");
    assert.equal(hook.current.data, null);
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    pending[3].resolve({ id: "reloaded" });
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.deepEqual(hook.current.data, { id: "reloaded" });

    hook.unmount();
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);
  } finally {
    env.restore();
  }
});

test("useAsyncQuery handles initial and refresh error states and respects isEqual", async () => {
  const env = createFakeBrowserEnv(false);
  const pending = [];

  try {
    const fetcher = () => {
      const d = deferred();
      pending.push(d);
      return d.promise;
    };

    const hook = mountHook(() =>
      useAsyncQuery(fetcher, {
        isEqual: (prev, next) => prev.version === next.version,
      }),
    );

    assert.equal(hook.current.status, "loading");
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    // Initial load failure enters error state with error populated.
    const initialErr = new Error("initial failure");
    pending[0].reject(initialErr);
    await flushMicrotasks();
    assert.equal(hook.current.status, "error");
    assert.equal(hook.current.error, initialErr);
    assert.equal(hook.current.refreshError, null);
    assert.equal(hook.current.data, null);

    // Retry recovers from initial error.
    hook.current.retry();
    assert.equal(hook.current.status, "loading");
    assert.equal(hook.current.error, null);

    const firstPayload = { version: 1, label: "v1" };
    pending[1].resolve(firstPayload);
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.error, null);
    assert.equal(hook.current.refreshError, null);
    assert.equal(hook.current.data, firstPayload);

    // Retry returning an equal payload preserves the existing object reference.
    hook.current.retry();
    assert.equal(hook.current.isRefreshing, true);
    pending[2].resolve({ version: 1, label: "v1-copy" });
    await flushMicrotasks();
    assert.equal(hook.current.isRefreshing, false);
    assert.equal(hook.current.data, firstPayload);

    // Retry failure when data already exists keeps status ready and sets refreshError.
    hook.current.retry();
    assert.equal(hook.current.isRefreshing, true);
    const refreshErr = new Error("refresh failure");
    pending[3].reject(refreshErr);
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.isRefreshing, false);
    assert.equal(hook.current.error, null);
    assert.equal(hook.current.refreshError, refreshErr);
    assert.equal(hook.current.data, firstPayload);

    // Subsequent successful retry clears refreshError and updates data.
    hook.current.retry();
    const nextPayload = { version: 2, label: "v2" };
    pending[4].resolve(nextPayload);
    await flushMicrotasks();
    assert.equal(hook.current.status, "ready");
    assert.equal(hook.current.refreshError, null);
    assert.equal(hook.current.data, nextPayload);
    assert.equal(env.activeTimerCount, 0);
    assert.equal(env.doc.listenerCount, 0);

    hook.unmount();
  } finally {
    env.restore();
  }
});
