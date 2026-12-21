import {
  createLatestRequestRunner,
  localDateRangeToUtcBounds,
  partitionTaskInterceptRules,
} from "./policy-audit-log.ts";
import assert from "node:assert/strict";
import test from "node:test";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("localDateRangeToUtcBounds converts Beijing date to half-open [start, nextDayStart) UTC bounds", () => {
  // Asia/Shanghai is UTC+8 -> getTimezoneOffset() === -480
  const bounds = localDateRangeToUtcBounds("2026-12-21", "2026-12-21", -480);
  assert.equal(bounds.from, "2026-12-20T16:00:00.000Z");
  assert.equal(bounds.to_before, "2026-12-21T16:00:00.000Z");

  const fromMs = Date.parse(bounds.from);
  const toBeforeMs = Date.parse(bounds.to_before);
  const inRange = (iso) => {
    const t = Date.parse(iso);
    return t >= fromMs && t < toBeforeMs;
  };

  // Beijing 2026-12-20 23:59:59 -> excluded
  assert.equal(inRange("2026-12-20T23:59:59+08:00"), false);
  // Beijing 2026-12-21 00:00:00 -> included
  assert.equal(inRange("2026-12-21T00:00:00+08:00"), true);
  // Beijing 2026-12-21 01:00:00 -> included (previously missed under UTC date parsing)
  assert.equal(inRange("2026-12-21T01:00:00+08:00"), true);
  // Beijing 2026-12-22 00:00:00 -> excluded (half-open upper bound)
  assert.equal(inRange("2026-12-22T00:00:00+08:00"), false);
  // Beijing 2026-12-22 01:00:00 -> excluded (previously leaked under UTC date parsing)
  assert.equal(inRange("2026-12-22T01:00:00+08:00"), false);
});

test("createLatestRequestRunner ignores late-resolving stale request and preserves latest filter state", async () => {
  const runner = createLatestRequestRunner();
  const state = { events: [], total: 0, loading: false, errors: [] };

  const reqA = deferred();
  const reqB = deferred();

  const pA = runner.run(() => reqA.promise, {
    onStart: () => {
      state.loading = true;
    },
    onSuccess: (res) => {
      state.events = res.events;
      state.total = res.total;
    },
    onError: (err) => {
      state.errors.push(String(err));
    },
    onFinish: () => {
      state.loading = false;
    },
  });

  // User switches filter before reqA returns.
  const pB = runner.run(() => reqB.promise, {
    onStart: () => {
      state.loading = true;
    },
    onSuccess: (res) => {
      state.events = res.events;
      state.total = res.total;
    },
    onError: (err) => {
      state.errors.push(String(err));
    },
    onFinish: () => {
      state.loading = false;
    },
  });

  // Newer request B resolves first.
  reqB.resolve({ events: [{ id: 2, action: "rule.revoked" }], total: 1 });
  await pB;
  assert.deepEqual(state.events, [{ id: 2, action: "rule.revoked" }]);
  assert.equal(state.total, 1);
  assert.equal(state.loading, false);

  // Older request A resolves late — must NOT overwrite B's events, total, or loading.
  reqA.resolve({ events: [{ id: 1, action: "rule.created" }], total: 99 });
  await pA;
  assert.deepEqual(state.events, [{ id: 2, action: "rule.revoked" }]);
  assert.equal(state.total, 1);
  assert.equal(state.loading, false);
  assert.deepEqual(state.errors, []);
});

test("createLatestRequestRunner keeps loading=true when stale request finishes or fails while newer request is pending", async () => {
  const runner = createLatestRequestRunner();
  const state = { events: [], total: 0, loading: false, errors: [] };

  const reqA = deferred();
  const reqB = deferred();

  const pA = runner.run(() => reqA.promise, {
    onStart: () => {
      state.loading = true;
    },
    onSuccess: (res) => {
      state.events = res.events;
      state.total = res.total;
    },
    onError: (err) => {
      state.errors.push(String(err));
    },
    onFinish: () => {
      state.loading = false;
    },
  });

  const pB = runner.run(() => reqB.promise, {
    onStart: () => {
      state.loading = true;
    },
    onSuccess: (res) => {
      state.events = res.events;
      state.total = res.total;
    },
    onError: (err) => {
      state.errors.push(String(err));
    },
    onFinish: () => {
      state.loading = false;
    },
  });

  // Stale request A fails while B is still in flight.
  reqA.reject(new Error("stale network error"));
  await pA;
  assert.equal(state.loading, true);
  assert.deepEqual(state.errors, []);

  // Now B finishes cleanly.
  reqB.resolve({ events: [{ id: 3 }], total: 1 });
  await pB;
  assert.equal(state.loading, false);
  assert.deepEqual(state.events, [{ id: 3 }]);
  assert.equal(state.total, 1);
});

test("partitionTaskInterceptRules separates active and read-only revoked rules", () => {
  const { active, revoked } = partitionTaskInterceptRules([
    { id: 1, status: "active", enabled: true },
    { id: 2, status: "revoked", enabled: false },
    { id: 3, enabled: false },
  ]);
  assert.deepEqual(
    active.map((r) => r.id),
    [1, 3],
  );
  assert.deepEqual(
    revoked.map((r) => r.id),
    [2],
  );
});
