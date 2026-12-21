import {
  buildExclusionChips,
  countExclusions,
  DEFAULT_TRAFFIC_FILTER_STATE,
  filterConfigToState,
  hasAnyTrafficFilter,
  parseTrafficFiltersFromSearch,
  serializeTrafficFiltersToSearch,
  stateToFilterConfig,
} from "./traffic-filters.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("traffic filter URL serialization round-trips positive, exclusion, toggle, and preset params", () => {
  const original = {
    ...DEFAULT_TRAFFIC_FILTER_STATE,
    host: "acme.com",
    method: "POST",
    query: "orders",
    body: "token",
    path: "/v1/",
    status: "2xx",
    respMin: "100",
    respMax: "5000",
    mimeTypes: ["json", "html"],
    hideStatic: true,
    inScope: true,
    scopeTaskId: "42",
    excludeHosts: ["cdn.acme.com", "static.acme.com"],
    excludePaths: ["/healthz"],
    excludeStatus: ["304", "4xx"],
    excludeMimes: ["image"],
  };

  const search = serializeTrafficFiltersToSearch(original, 7);
  const parsed = parseTrafficFiltersFromSearch(`?${search}`);

  assert.equal(parsed.presetId, 7);
  assert.deepEqual(parsed.filters, original);
});

test("parseTrafficFiltersFromSearch handles comma-separated params and defaults cleanly", () => {
  const parsed = parseTrafficFiltersFromSearch(
    "?mime=json,html&exclude_host=cdn.acme.com,ads.acme.com&hide_static=true",
  );
  assert.equal(parsed.presetId, null);
  assert.deepEqual(parsed.filters.mimeTypes, ["json", "html"]);
  assert.deepEqual(parsed.filters.excludeHosts, ["cdn.acme.com", "ads.acme.com"]);
  assert.equal(parsed.filters.hideStatic, true);
  assert.equal(parsed.filters.inScope, false);
  assert.equal(parsed.filters.method, "all");
  assert.equal(parsed.filters.status, "all");
});

test("preset config conversion and exclusion chip helpers work consistently", () => {
  const state = filterConfigToState({
    hide_static: true,
    in_scope: true,
    scope_task_id: 12,
    mime_types: ["json", "JSON"],
    exclude_hosts: ["cdn.acme.com"],
    exclude_status: ["304"],
    exclude_mimes: ["image"],
  });

  assert.equal(hasAnyTrafficFilter(state), true);
  assert.equal(hasAnyTrafficFilter(DEFAULT_TRAFFIC_FILTER_STATE), false);
  assert.equal(countExclusions(state), 3);

  const chips = buildExclusionChips(state);
  assert.deepEqual(
    chips.map((c) => c.label),
    ["排除 host: cdn.acme.com", "排除状态码: 304", "排除 MIME: 图片"],
  );

  const cfg = stateToFilterConfig(state);
  assert.deepEqual(cfg, {
    hide_static: true,
    in_scope: true,
    scope_task_id: 12,
    mime_types: ["json"],
    exclude_hosts: ["cdn.acme.com"],
    exclude_status: ["304"],
    exclude_mimes: ["image"],
  });
});
