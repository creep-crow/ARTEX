import {
  abortableSleep,
  createUpdateLifecycle,
  isStaleUpdateProgress,
  waitForNewVersionLoop,
} from "./update-lifecycle.ts";
import assert from "node:assert/strict";
import test from "node:test";

function createFakeStreamFactory() {
  const streams = [];
  const createEventSource = (url) => {
    const es = {
      url,
      closed: false,
      onmessage: null,
      onerror: null,
      close() {
        this.closed = true;
      },
      emitMessage(payload) {
        if (this.closed) return;
        this.onmessage?.({ data: JSON.stringify(payload) });
      },
      emitError() {
        if (this.closed) return;
        this.onerror?.();
      },
    };
    streams.push(es);
    return es;
  };
  return { streams, createEventSource };
}

function createHarness(overrides = {}) {
  const { streams, createEventSource } = createFakeStreamFactory();
  const state = {
    busy: false,
    restarting: false,
    progress: null,
    successes: [],
    errors: [],
    reloads: 0,
    healthCalls: 0,
    applyCalls: 0,
  };

  const streamRef = { current: null };
  const abortRef = { current: null };
  const activeRunIdRef = { current: 0 };
  const mountedRef = { current: true };

  const sleepFn =
    overrides.sleepFn ??
    (async (_ms, signal) => {
      await Promise.resolve();
      return !signal?.aborted;
    });

  const controller = createUpdateLifecycle({
    streamRef,
    abortRef,
    activeRunIdRef,
    mountedRef,
    streamUrl: "/api/update/stream",
    applyUpdate:
      overrides.applyUpdate ??
      (async () => {
        state.applyCalls += 1;
        return { ok: true, target: "v0.4.0", run_id: 2 };
      }),
    rollbackUpdate: overrides.rollbackUpdate ?? (async () => ({ ok: true })),
    createEventSource,
    setBusy: (b) => {
      state.busy = b;
    },
    setRestarting: (r) => {
      state.restarting = r;
    },
    setProgress: (p) => {
      state.progress = p;
    },
    onSuccess: (m) => state.successes.push(m),
    onError: (m) => state.errors.push(m),
    reloadFn: () => {
      state.reloads += 1;
    },
    fetchFn:
      overrides.fetchFn ??
      (async () => {
        state.healthCalls += 1;
        return {
          ok: true,
          json: async () => ({ version: "v0.3.8" }),
        };
      }),
    sleepFn,
    nowFn: overrides.nowFn,
    restartTimeoutMs: overrides.restartTimeoutMs ?? 1000,
    pollIntervalMs: overrides.pollIntervalMs ?? 10,
    reloadDelayMs: overrides.reloadDelayMs ?? 10,
    maxReconnects: overrides.maxReconnects ?? 2,
    reconnectDelayMs: overrides.reconnectDelayMs ?? 10,
  });

  return {
    controller,
    streams,
    state,
    refs: { streamRef, abortRef, activeRunIdRef, mountedRef },
  };
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

test("isStaleUpdateProgress rejects only run_ids strictly older than activeRunId", () => {
  assert.equal(isStaleUpdateProgress({ run_id: 1, phase: "failed", percent: -1, message: "old" }, 2), true);
  assert.equal(isStaleUpdateProgress({ run_id: 0, phase: "idle", percent: -1, message: "" }, 2), true);
  assert.equal(isStaleUpdateProgress({ run_id: 2, phase: "failed", percent: -1, message: "current" }, 2), false);
  assert.equal(isStaleUpdateProgress({ run_id: 3, phase: "downloading", percent: 10, message: "newer" }, 2), false);
  // Backward compatibility: older server payloads without run_id are accepted.
  assert.equal(isStaleUpdateProgress({ phase: "downloading", percent: 50, message: "legacy" }, 2), false);
});

test("startUpdate calls applyUpdate before opening SSE and ignores stale PhaseFailed snapshots from prior runs", async () => {
  const order = [];
  let resolveApply;
  const applyPromise = new Promise((r) => {
    resolveApply = r;
  });

  const h = createHarness({
    applyUpdate: async () => {
      order.push("applyUpdate");
      return applyPromise;
    },
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ version: "v0.4.0" }),
    }),
  });

  const startPromise = h.controller.startUpdate("v0.3.8");
  // Stream must NOT be opened before applyUpdate resolves.
  assert.equal(h.streams.length, 0);
  assert.equal(h.state.busy, true);

  resolveApply({ ok: true, target: "v0.4.0", run_id: 2 });
  await startPromise;

  assert.deepEqual(order, ["applyUpdate"]);
  assert.equal(h.streams.length, 1);
  assert.equal(h.refs.activeRunIdRef.current, 2);

  const es = h.streams[0];
  // Stale PhaseFailed from run 1 must be ignored completely: stream stays open, busy stays true, no error toast.
  es.emitMessage({ run_id: 1, phase: "failed", percent: -1, message: "更新失败", error: "old timeout" });
  assert.equal(es.closed, false);
  assert.equal(h.state.busy, true);
  assert.equal(h.state.errors.length, 0);

  // Live progress from run 2 updates progress normally.
  es.emitMessage({ run_id: 2, phase: "downloading", percent: 55, message: "下载中 55%" });
  assert.equal(h.state.progress?.percent, 55);
  assert.equal(es.closed, false);

  // Staged from run 2 closes stream and transitions to waitForNewVersion -> reload.
  es.emitMessage({ run_id: 2, phase: "staged", percent: 100, message: "已就绪" });
  await flushMicrotasks(12);
  assert.equal(es.closed, true);
  assert.equal(h.state.reloads, 1);
  assert.equal(h.state.errors.length, 0);
});

test("startUpdate failure does not open EventSource and resets busy to false", async () => {
  const h = createHarness({
    applyUpdate: async () => {
      throw new Error("409 conflict");
    },
  });

  await h.controller.startUpdate("v0.3.8");
  assert.equal(h.streams.length, 0);
  assert.equal(h.state.busy, false);
  assert.equal(h.state.progress, null);
  assert.equal(h.state.errors.length, 1);
  assert.match(h.state.errors[0], /409 conflict/);
});

test("onerror during download reconnects when /api/health reports same version and resumes progress", async () => {
  const h = createHarness({
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ version: "v0.3.8" }),
    }),
  });

  await h.controller.startUpdate("v0.3.8");
  assert.equal(h.streams.length, 1);

  // Simulate transient proxy drop during download.
  h.streams[0].emitError();
  await flushMicrotasks(12);

  assert.equal(h.streams[0].closed, true);
  assert.equal(h.streams.length, 2);
  assert.equal(h.state.busy, true);
  assert.equal(h.state.errors.length, 0);

  // Reconnected stream delivers fresh progress for run 2.
  h.streams[1].emitMessage({ run_id: 2, phase: "downloading", percent: 80, message: "下载中 80%" });
  assert.equal(h.state.progress?.percent, 80);
});

test("onerror exhausts bounded reconnects and clears busy with an actionable error toast", async () => {
  const h = createHarness({
    maxReconnects: 2,
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ version: "v0.3.8" }),
    }),
  });

  await h.controller.startUpdate("v0.3.8");
  // Initial stream + 2 reconnect attempts all fail.
  h.streams[0].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 2);

  h.streams[1].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 3);

  h.streams[2].emitError();
  await flushMicrotasks(12);

  assert.equal(h.streams.length, 3);
  assert.equal(h.state.busy, false);
  assert.equal(h.state.errors.length, 1);
  assert.match(h.state.errors[0], /连接中断/);
});

test("duplicate progress snapshots on SSE reconnect preserve reconnectAttempt and stop after maxReconnects", async () => {
  const h = createHarness({
    maxReconnects: 2,
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ version: "v0.3.8" }),
    }),
  });

  await h.controller.startUpdate("v0.3.8");
  const snapshot = { run_id: 2, phase: "downloading", percent: 0, message: "准备中…" };

  // Simulate server resending the same initial snapshot on every subscribe before dropping.
  for (let round = 0; round < 5; round += 1) {
    const es = h.streams[h.streams.length - 1];
    if (!es || es.closed) break;
    es.emitMessage(snapshot);
    es.emitError();
    await flushMicrotasks(12);
  }

  // 1 initial connection + 2 reconnects = 3 total; must stop retrying and unlock buttons.
  assert.equal(h.streams.length, 3);
  assert.equal(h.streams[2].closed, true);
  assert.equal(h.state.busy, false);
  assert.equal(h.state.errors.length, 1);
  assert.match(h.state.errors[0], /连接中断/);
});

test("genuine progress advancement after reconnect resets reconnectAttempt budget", async () => {
  const h = createHarness({
    maxReconnects: 2,
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ version: "v0.3.8" }),
    }),
  });

  await h.controller.startUpdate("v0.3.8");
  // Connection 1: initial 0% snapshot, then drops -> reconnect #1 (connection 2).
  h.streams[0].emitMessage({ run_id: 2, phase: "downloading", percent: 0, message: "准备中…" });
  h.streams[0].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 2);

  // Connection 2: duplicate 0% snapshot (keeps attempt=1), then advances to 40% (resets attempt=0), then drops.
  h.streams[1].emitMessage({ run_id: 2, phase: "downloading", percent: 0, message: "准备中…" });
  h.streams[1].emitMessage({ run_id: 2, phase: "downloading", percent: 40, message: "下载中 40%" });
  h.streams[1].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 3);

  // Because attempt was reset to 0 on 40%, we still have the full 2 reconnects budget if 40% repeats and drops.
  h.streams[2].emitMessage({ run_id: 2, phase: "downloading", percent: 40, message: "下载中 40%" });
  h.streams[2].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 4);

  h.streams[3].emitMessage({ run_id: 2, phase: "downloading", percent: 40, message: "下载中 40%" });
  h.streams[3].emitError();
  await flushMicrotasks(12);
  assert.equal(h.streams.length, 4);
  assert.equal(h.state.busy, false);
  assert.equal(h.state.errors.length, 1);
});

test("onerror when /api/health is unreachable transitions to waitForNewVersion and reloads once new version comes up", async () => {
  let healthAttempt = 0;
  const h = createHarness({
    fetchFn: async () => {
      healthAttempt += 1;
      if (healthAttempt <= 2) {
        throw new TypeError("Failed to fetch");
      }
      return {
        ok: true,
        json: async () => ({ version: "v0.4.0" }),
      };
    },
  });

  await h.controller.startUpdate("v0.3.8");
  h.streams[0].emitError();
  await flushMicrotasks(20);

  assert.equal(h.state.restarting, true);
  assert.equal(h.state.reloads, 1);
  assert.equal(h.state.successes.length, 1);
  assert.match(h.state.successes[0], /v0\.4\.0/);
});

test("dispose during active SSE streaming closes EventSource and suppresses subsequent events", async () => {
  const h = createHarness();
  await h.controller.startUpdate("v0.3.8");

  const es = h.streams[0];
  assert.equal(es.closed, false);

  h.controller.dispose();
  assert.equal(es.closed, true);
  assert.equal(h.refs.streamRef.current, null);
  assert.equal(h.refs.mountedRef.current, false);

  // Even if an event fires later on a misbehaving EventSource, state must not mutate.
  es.onmessage?.({ data: JSON.stringify({ run_id: 2, phase: "failed", percent: -1, message: "late" }) });
  assert.equal(h.state.errors.length, 0);
});

test("dispose during waitForNewVersion stops /api/health polling and prevents window.location.reload()", async () => {
  let releasePreReloadSleep;
  let sleepCalls = 0;
  let healthCalls = 0;

  const h = createHarness({
    fetchFn: async () => {
      healthCalls += 1;
      return {
        ok: true,
        json: async () => ({ version: "v0.4.0" }),
      };
    },
    sleepFn: (_ms, signal) => {
      sleepCalls += 1;
      if (sleepCalls === 1) {
        // First sleep (poll interval) completes immediately.
        return Promise.resolve(!signal?.aborted);
      }
      // Second sleep (800ms pre-reload delay) waits until aborted or manually released.
      return new Promise((resolve) => {
        if (signal?.aborted) {
          resolve(false);
          return;
        }
        signal?.addEventListener("abort", () => resolve(false), { once: true });
        releasePreReloadSleep = () => resolve(true);
      });
    },
  });

  const waitPromise = h.controller.waitForNewVersion("v0.3.8");
  await flushMicrotasks(8);
  assert.equal(healthCalls, 1);
  assert.equal(h.state.reloads, 0);

  // Unmount during the 800ms pre-reload delay: must abort and NEVER call reload().
  h.controller.dispose();
  releasePreReloadSleep?.();
  const outcome = await waitPromise;
  assert.equal(outcome, "aborted");
  assert.equal(h.state.reloads, 0);
});

test("waitForNewVersionLoop ignores temporary restarts of the same version and stops polling on abort", async () => {
  const controller = new AbortController();
  let calls = 0;
  let reloaded = 0;

  const loopPromise = waitForNewVersionLoop({
    fromVersion: "v0.3.8",
    signal: controller.signal,
    fetchFn: async () => {
      calls += 1;
      if (calls === 2) {
        controller.abort();
      }
      return {
        ok: true,
        json: async () => ({ version: "v0.3.8" }),
      };
    },
    sleepFn: async (_ms, signal) => !signal?.aborted,
    timeoutMs: 10_000,
    pollIntervalMs: 10,
    reloadDelayMs: 10,
    onNewVersion: () => {
      throw new Error("should not report new version for same-version health checks");
    },
    onTimeout: () => {
      throw new Error("should not time out when aborted");
    },
    reloadFn: () => {
      reloaded += 1;
    },
  });

  const outcome = await loopPromise;
  assert.equal(outcome, "aborted");
  assert.equal(calls, 2);
  assert.equal(reloaded, 0);
});

test("attachIfActive re-attaches to an active run on mount and ignores idle/failed snapshots", () => {
  // Case 1: failed snapshot on mount -> closes silently without setting busy or error toast.
  const h1 = createHarness();
  h1.controller.attachIfActive("v0.3.8");
  assert.equal(h1.streams.length, 1);
  h1.streams[0].emitMessage({ run_id: 1, phase: "failed", percent: -1, message: "旧失败" });
  assert.equal(h1.streams[0].closed, true);
  assert.equal(h1.state.busy, false);
  assert.equal(h1.state.errors.length, 0);

  // Case 2: active downloading run on mount -> adopts run_id, sets busy, and tracks progress.
  const h2 = createHarness();
  h2.controller.attachIfActive("v0.3.8");
  assert.equal(h2.streams.length, 1);
  h2.streams[0].emitMessage({ run_id: 3, phase: "downloading", percent: 33, message: "下载中 33%" });
  assert.equal(h2.streams[0].closed, false);
  assert.equal(h2.state.busy, true);
  assert.equal(h2.refs.activeRunIdRef.current, 3);
  assert.equal(h2.state.progress?.percent, 33);
});

test("abortableSleep resolves false immediately when signal aborts", async () => {
  const ctrl = new AbortController();
  const p = abortableSleep(60_000, ctrl.signal);
  ctrl.abort();
  assert.equal(await p, false);
});
