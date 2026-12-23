import { ApiError, formatApiError } from "./api-error.ts";
import { formatBytes } from "./format.ts";
import {
  formatTrafficDeleteError,
  formatTrafficDeleteSuccess,
  getTrafficHeaderState,
  resolveRewriteRulesError,
  resolveTrafficPollOutcome,
} from "./traffic-error-state.ts";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const sampleTraffic = {
  enabled: true,
  proxy: "127.0.0.1:8080",
  count: 12,
  total: 12,
  exchanges: [
    {
      id: "ex-1",
      ts: "2026-12-23T10:00:00Z",
      host: "api.example.com",
      method: "GET",
      url: "https://api.example.com/v1/users",
      status: 200,
      content_type: "application/json",
      resp_len: 512,
    },
  ],
};

const sampleHosts = [{ host: "api.example.com", count: 12 }];

test("resolveTrafficPollOutcome records initial traffic error when nothing has loaded yet", () => {
  const err = new ApiError({ message: "network down", status: null, path: "/traffic", isNetworkError: true });
  const outcome = resolveTrafficPollOutcome({
    hasLoadedTraffic: false,
    currentTraffic: null,
    currentHosts: [],
    trafficResult: { status: "rejected", reason: err },
    hostsResult: { status: "rejected", reason: err },
  });

  assert.equal(outcome.hasLoadedTraffic, false);
  assert.equal(outcome.traffic, null);
  assert.equal(outcome.trafficError, err);
  assert.equal(outcome.trafficRefreshError, null);
  assert.equal(outcome.hostsError, err);
});

test("resolveTrafficPollOutcome preserves existing rows and sets refresh error on subsequent poll failure", () => {
  const err = new ApiError({ message: "503", status: 503, path: "/traffic" });
  const outcome = resolveTrafficPollOutcome({
    hasLoadedTraffic: true,
    currentTraffic: sampleTraffic,
    currentHosts: sampleHosts,
    trafficResult: { status: "rejected", reason: err },
    hostsResult: { status: "fulfilled", value: { hosts: sampleHosts } },
  });

  assert.equal(outcome.hasLoadedTraffic, true);
  assert.equal(outcome.traffic, sampleTraffic);
  assert.equal(outcome.trafficError, null);
  assert.equal(outcome.trafficRefreshError, err);
  assert.equal(outcome.hostsError, null);
  assert.deepEqual(outcome.hosts, sampleHosts);
});

test("resolveTrafficPollOutcome records hostsError while preserving traffic when only api.trafficHosts fails", () => {
  const hostsErr = new ApiError({ message: "500", status: 500, path: "/traffic/hosts" });
  const outcome = resolveTrafficPollOutcome({
    hasLoadedTraffic: false,
    currentTraffic: null,
    currentHosts: [],
    trafficResult: { status: "fulfilled", value: sampleTraffic },
    hostsResult: { status: "rejected", reason: hostsErr },
  });

  assert.equal(outcome.hasLoadedTraffic, true);
  assert.equal(outcome.traffic, sampleTraffic);
  assert.equal(outcome.trafficError, null);
  assert.equal(outcome.trafficRefreshError, null);
  assert.equal(outcome.hostsError, hostsErr);
});

test("resolveTrafficPollOutcome clears errors after recovery", () => {
  const outcome = resolveTrafficPollOutcome({
    hasLoadedTraffic: true,
    currentTraffic: sampleTraffic,
    currentHosts: sampleHosts,
    trafficResult: { status: "fulfilled", value: sampleTraffic },
    hostsResult: { status: "fulfilled", value: { hosts: sampleHosts } },
  });

  assert.equal(outcome.trafficError, null);
  assert.equal(outcome.trafficRefreshError, null);
  assert.equal(outcome.hostsError, null);
});

test("getTrafficHeaderState never falls back to 已停用 or 共 0 条 on initial load or error", () => {
  assert.deepEqual(getTrafficHeaderState(null, null), {
    kind: "loading",
    label: "加载中…",
    countText: "加载中…",
  });
  assert.deepEqual(getTrafficHeaderState(null, new Error("boom")), {
    kind: "error",
    label: "加载失败",
    countText: "暂不可用",
  });
  assert.deepEqual(getTrafficHeaderState(sampleTraffic, null), {
    kind: "enabled",
    label: "录制中",
    count: 12,
  });
  assert.deepEqual(getTrafficHeaderState({ ...sampleTraffic, enabled: false, count: 0 }, null), {
    kind: "disabled",
    label: "已停用",
    count: 0,
  });
});

test("formatTrafficDeleteSuccess formats all three modes with deleted count", () => {
  const fmt = (b) => formatBytes(b, { maxUnit: "GB", zeroFallback: "0 B" });
  assert.equal(
    formatTrafficDeleteSuccess("all", { deleted: 42, reclaimed: 2048 }, fmt),
    "已清空 42 条流量，释放 2.0 KB 存储",
  );
  assert.equal(formatTrafficDeleteSuccess("all", { deleted: 5, reclaimed: 0 }, fmt), "已清空 5 条流量");
  assert.equal(formatTrafficDeleteSuccess("selected", { deleted: 7 }, fmt), "已删除 7 条流量");
  assert.equal(formatTrafficDeleteSuccess("filter", { deleted: 3 }, fmt), "已删除 3 条流量");
});

test("formatTrafficDeleteError sanitizes errors via formatApiError for all three modes", () => {
  const serverErr = new ApiError({
    message: "DELETE /traffic/hosts: 500",
    status: 500,
    path: "/traffic/hosts",
    method: "DELETE",
    detail: "pq: connection refused at /srv/db.go:42",
  });

  const allErr = formatTrafficDeleteError("all", serverErr, formatApiError);
  assert.equal(allErr.detail, "服务暂时不可用，请稍后重试");
  assert.equal(allErr.toastMessage, "清空失败：服务暂时不可用，请稍后重试");

  const selectedErr = formatTrafficDeleteError("selected", serverErr, formatApiError);
  assert.equal(selectedErr.detail, "服务暂时不可用，请稍后重试");
  assert.equal(selectedErr.toastMessage, "删除失败：服务暂时不可用，请稍后重试");

  const filterErr = formatTrafficDeleteError("filter", new Error("GET /internal/stack\nError: trace"), formatApiError);
  assert.equal(filterErr.detail, "删除流量失败，请稍后重试");
  assert.equal(filterErr.toastMessage, "删除失败：删除流量失败，请稍后重试");
});

test("resolveRewriteRulesError distinguishes initial failure from refresh failure", () => {
  const err = new Error("failed");
  assert.deepEqual(resolveRewriteRulesError(false, err), { error: err, refreshError: null });
  assert.deepEqual(resolveRewriteRulesError(true, err), { error: null, refreshError: err });
});

test("regression: traffic page and MatchReplaceRulesPanel wire QueryErrorState, StaleDataBanner, and formatApiError", () => {
  const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
  const trafficSource = fs.readFileSync(path.join(webRoot, "src/app/(main)/function/traffic/page.tsx"), "utf8");
  const rulesSource = fs.readFileSync(path.join(webRoot, "src/components/match-replace-rules-panel.tsx"), "utf8");

  assert.doesNotMatch(trafficSource, /（无法加载报文）/, "static exchange detail fallback must be removed");
  assert.match(trafficSource, /const\s*\{\s*refresh:\s*refreshTraffic\s*\}\s*=\s*useVisibilityPoll\s*\(/);
  assert.match(trafficSource, /<QueryErrorState\b/);
  assert.match(trafficSource, /<StaleDataBanner\b/);
  assert.match(trafficSource, /formatApiError/);

  assert.match(rulesSource, /<QueryErrorState\b/);
  assert.match(rulesSource, /<StaleDataBanner\b/);
  assert.match(rulesSource, /error\?:\s*unknown/);
  assert.match(rulesSource, /refreshError\?:\s*unknown/);
});
