import { DASHBOARD_RECENT_FINDINGS_LIMIT, mapDashboardFindingStats, tasksEqual } from "./dashboard-utils.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

function makeTask(id, overrides = {}) {
  return {
    id,
    description: `Task ${id}`,
    goal: "Find vulnerabilities",
    status: "running",
    created_at: "2026-07-25T10:00:00Z",
    created_unix: 1784973600,
    last_activity_unix: 1784977200,
    engine_mode: "exploring",
    goals_total: 5,
    goals_met: 2,
    in_flight: 1,
    llm_profile_id: 1,
    tokens: {
      input_tokens: 1200,
      output_tokens: 340,
      cache_read_tokens: 500,
      cache_write_tokens: 100,
    },
    ...overrides,
  };
}

test("tasksEqual returns true for identical or shallow-equal task arrays", () => {
  const a = [makeTask("1"), makeTask("2", { status: "done", in_flight: 0 })];
  const b = [makeTask("1"), makeTask("2", { status: "done", in_flight: 0 })];

  assert.equal(tasksEqual(a, a), true);
  assert.equal(tasksEqual(a, b), true);
  assert.equal(tasksEqual([], []), true);
});

test("tasksEqual returns false when array length or any dashboard-rendered task field changes", () => {
  const base = [makeTask("1")];

  assert.equal(tasksEqual(base, []), false);
  assert.equal(tasksEqual(base, [makeTask("2")]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { description: "Updated" })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { status: "paused" })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { engine_mode: "paused" })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { goals_total: 6 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { goals_met: 3 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { in_flight: 2 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { last_activity_unix: 1784977205 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { created_unix: 1784973605 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { created_at: "2026-07-26T10:00:00Z" })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { llm_profile_id: 2 })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { tokens: { ...base[0].tokens, input_tokens: 1201 } })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { tokens: { ...base[0].tokens, output_tokens: 341 } })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { tokens: { ...base[0].tokens, cache_read_tokens: 501 } })]), false);
  assert.equal(tasksEqual(base, [makeTask("1", { tokens: { ...base[0].tokens, cache_write_tokens: 101 } })]), false);
});

test("tasksEqual ignores unrendered fields and does not call JSON.stringify", () => {
  const circular = {};
  circular.self = circular;
  const stringifyTrap = {
    toJSON() {
      throw new Error("JSON.stringify must not be called in tasksEqual");
    },
  };

  const prev = [
    makeTask("1", {
      goal: "Initial goal",
      llm_failover_reason: "none",
      extra: circular,
    }),
  ];
  const next = [
    makeTask("1", {
      goal: "Changed unrendered goal",
      llm_failover_reason: "fallback",
      extra: stringifyTrap,
    }),
  ];

  // If JSON.stringify were reintroduced, this would throw TypeError (circular) or Error (toJSON trap).
  assert.equal(tasksEqual(prev, next), true);
});

test("tasksEqual treats missing tokens and all-zero tokens consistently", () => {
  const withoutTokens = [makeTask("1", { tokens: undefined })];
  const zeroTokens = [
    makeTask("1", {
      tokens: {
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
      },
    }),
  ];
  assert.equal(tasksEqual(withoutTokens, zeroTokens), true);
});

test("mapDashboardFindingStats returns exact totals beyond 500 rows without truncation", () => {
  assert.deepEqual(mapDashboardFindingStats(null), {
    total: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  });
  assert.deepEqual(mapDashboardFindingStats(undefined), {
    total: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  });

  const stats = {
    total: 1250,
    pending: 420,
    critical: 120,
    high: 380,
    medium: 450,
    low: 300,
    vulnclasses: ["SQLi", "XSS"],
    tasks: [],
  };

  assert.deepEqual(mapDashboardFindingStats(stats), {
    total: 1250,
    bySeverity: { critical: 120, high: 380, medium: 450, low: 300 },
  });
  assert.equal(DASHBOARD_RECENT_FINDINGS_LIMIT, 8);
});

test("dashboard page does not reintroduce JSON.stringify, dead polls, or unpaginated findings()", () => {
  const dashboardSource = readFileSync(new URL("../app/(main)/dashboard/page.tsx", import.meta.url), "utf8");

  assert.doesNotMatch(dashboardSource, /JSON\.stringify\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.findings\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.tokenStats\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.assetCounts\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.agents\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.mcpServers\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.skills\s*\(/);
  assert.doesNotMatch(dashboardSource, /api\.tools\s*\(/);
  assert.match(dashboardSource, /api\.findingStats\s*\(/);
  assert.match(dashboardSource, /api\.findingsPage\s*\(/);
});
