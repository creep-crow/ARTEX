import {
  buildDailyTokenSeriesNew,
  estimateUsageCost,
  formatUsd,
  groupLiveProfileUsage,
  UNMAPPED_PROFILE_TAB,
} from "./token-usage.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("daily bar math subtracts cacheRead from input and includes cacheWrite without double-counting", () => {
  const profileIdByName = new Map([["prod", 1]]);
  const series = buildDailyTokenSeriesNew(
    [
      {
        profile_name: "prod",
        date: "2026-12-20",
        input_tokens: 1000,
        output_tokens: 200,
        cache_read_tokens: 600,
        cache_write_tokens: 150,
      },
      {
        profile_name: "prod",
        date: "2026-12-21",
        input_tokens: 100,
        output_tokens: 50,
        cache_read_tokens: 250, // edge case: cacheRead > input clamps to 0
        cache_write_tokens: 25,
      },
    ],
    profileIdByName,
    "all",
    "2026-12-01",
  );

  assert.equal(series.length, 2);
  assert.deepEqual(series[0], {
    date: "12-20",
    uncachedInput: 400,
    cacheRead: 600,
    cacheWrite: 150,
    output: 200,
  });
  // Total stacked height equals input + cacheWrite + output = 1000 + 150 + 200 = 1350
  const bar0Height = series[0].uncachedInput + series[0].cacheRead + series[0].cacheWrite + series[0].output;
  assert.equal(bar0Height, 1350);

  assert.deepEqual(series[1], {
    date: "12-21",
    uncachedInput: 0,
    cacheRead: 250,
    cacheWrite: 25,
    output: 50,
  });
});

test("unmatched profile_name routes to explicit Unmapped bucket and never mutates default profile", () => {
  const profileIdByName = new Map([["active-default", 1]]);
  const { buckets, unmappedDetails } = groupLiveProfileUsage(
    [
      {
        profile_name: "active-default",
        calls: 10,
        tasks: 2,
        input_tokens: 5000,
        output_tokens: 500,
        cache_read_tokens: 2000,
        cache_write_tokens: 300,
      },
      {
        profile_name: "deleted-profile",
        calls: 4,
        tasks: 1,
        input_tokens: 1200,
        output_tokens: 100,
        cache_read_tokens: 400,
        cache_write_tokens: 50,
      },
      {
        profile_name: "",
        calls: 2,
        tasks: 1,
        input_tokens: 300,
        output_tokens: 50,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
      },
    ],
    profileIdByName,
  );

  // Default profile stays untouched
  assert.deepEqual(buckets.get(1), {
    input: 5000,
    output: 500,
    cacheRead: 2000,
    cacheWrite: 300,
    taskCount: 2,
  });

  // Unmatched rows are isolated in UNMAPPED_PROFILE_TAB
  assert.deepEqual(buckets.get(UNMAPPED_PROFILE_TAB), {
    input: 1500,
    output: 150,
    cacheRead: 400,
    cacheWrite: 50,
    taskCount: 2,
  });

  assert.equal(unmappedDetails.length, 2);
  assert.equal(unmappedDetails[0].rawName, "deleted-profile");
  assert.equal(unmappedDetails[0].displayLabel, "deleted-profile");
  assert.equal(unmappedDetails[1].rawName, "");
  assert.equal(unmappedDetails[1].displayLabel, "(empty)");
});

test("estimateUsageCost computes USD spend, cost per completed task, and marks unpriced models", () => {
  const profileIdByName = new Map([
    ["default", 1],
    ["secondary", 2],
  ]);
  const byModel = [
    {
      profile_name: "default",
      model: "claude-sonnet-4",
      calls: 10,
      tasks: 2,
      input_tokens: 1_000_000, // 400k uncached + 600k cacheRead
      output_tokens: 100_000,
      cache_read_tokens: 600_000,
      cache_write_tokens: 200_000,
    },
    {
      profile_name: "secondary",
      model: "custom-unpriced-model",
      calls: 5,
      tasks: 1,
      input_tokens: 500_000,
      output_tokens: 50_000,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
    },
  ];
  const pricing = [
    {
      model: "claude-sonnet-4",
      input_per_million: 3, // 0.4M * $3 = $1.20
      output_per_million: 15, // 0.1M * $15 = $1.50
      cache_read_per_million: 0.3, // 0.6M * $0.30 = $0.18
      cache_write_per_million: 3.75, // 0.2M * $3.75 = $0.75
    },
  ];
  // Expected priced cost = 1.20 + 1.50 + 0.18 + 0.75 = $3.63

  // Filtering to priced profile 1
  const pricedOnly = estimateUsageCost(byModel, pricing, profileIdByName, 1, 2);
  assert.equal(pricedOnly.status, "priced");
  assert.ok(Math.abs((pricedOnly.totalEstimatedCostUsd ?? 0) - 3.63) < 1e-9);
  assert.ok(Math.abs((pricedOnly.costPerCompletedTaskUsd ?? 0) - 1.815) < 1e-9);
  assert.equal(pricedOnly.unpricedModelCount, 0);

  // Filtering to unpriced profile 2 -> must NOT be $0.00
  const unpricedOnly = estimateUsageCost(byModel, pricing, profileIdByName, 2, 1);
  assert.equal(unpricedOnly.status, "unpriced");
  assert.equal(unpricedOnly.totalEstimatedCostUsd, null);
  assert.equal(unpricedOnly.costPerCompletedTaskUsd, null);
  assert.deepEqual(unpricedOnly.unpricedModels, ["custom-unpriced-model"]);

  // Viewing all -> partial
  const all = estimateUsageCost(byModel, pricing, profileIdByName, "all", 3);
  assert.equal(all.status, "partial");
  assert.ok(Math.abs((all.totalEstimatedCostUsd ?? 0) - 3.63) < 1e-9);
  assert.equal(all.pricedModelCount, 1);
  assert.equal(all.unpricedModelCount, 1);
});

test("formatUsd formats small and large currency amounts cleanly", () => {
  assert.equal(formatUsd(0), "$0.00");
  assert.equal(formatUsd(0.0042), "$0.0042");
  assert.equal(formatUsd(3.63), "$3.63");
  assert.equal(formatUsd(1234.5), "$1,234.50");
});
