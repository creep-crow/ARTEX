import {
  buildExclusionChips,
  clearDeletedPresetFromState,
  countExclusions,
  DEFAULT_TRAFFIC_FILTER_STATE,
  filterConfigToState,
  hasAnyTrafficFilter,
  hasSensitiveTrafficFilterText,
  parseTrafficFiltersFromSearch,
  serializeTrafficFiltersToSearch,
  stateToFilterConfig,
} from "./traffic-filters.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("traffic filter URL serialization omits sensitive query/body by default while round-tripping structural params", () => {
  const fakeQuery = "FAKE_SENSITIVE_QUERY_9981";
  const fakeBody = "FAKE_SENSITIVE_BODY_7742";
  const original = {
    ...DEFAULT_TRAFFIC_FILTER_STATE,
    host: "acme.com",
    method: "POST",
    query: fakeQuery,
    body: fakeBody,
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

  // Unsaved state with sensitive search terms must never leak into the URL.
  const unsavedSearch = serializeTrafficFiltersToSearch(original, null);
  assert.equal(unsavedSearch.includes(fakeQuery), false);
  assert.equal(unsavedSearch.includes(fakeBody), false);
  assert.equal(unsavedSearch.includes("q="), false);
  assert.equal(unsavedSearch.includes("body="), false);

  // Saved/active preset URL includes preset id + structural params, never q/body.
  const search = serializeTrafficFiltersToSearch(original, 7);
  assert.equal(search.includes(fakeQuery), false);
  assert.equal(search.includes(fakeBody), false);

  const parsed = parseTrafficFiltersFromSearch(`?${search}`);
  assert.equal(parsed.presetId, 7);
  assert.deepEqual(parsed.filters, {
    ...original,
    query: "",
    body: "",
  });
});

test("clearDeletedPresetFromState scrubs sensitive plaintext and URL state after preset deletion", () => {
  const fakeQuery = "FAKE_SECRET_TOKEN_DELETE_101";
  const fakeBody = "FAKE_SECRET_BODY_DELETE_202";
  const activeState = {
    ...DEFAULT_TRAFFIC_FILTER_STATE,
    host: "api.acme.test",
    query: fakeQuery,
    body: fakeBody,
    hideStatic: true,
  };

  assert.equal(hasSensitiveTrafficFilterText(activeState), true);

  // Deleting the active preset clears presetId AND all filter fields including sensitive text.
  const afterActiveDelete = clearDeletedPresetFromState(activeState, 12, {
    id: 12,
    filters: { host: "api.acme.test", q: fakeQuery, body: fakeBody, hide_static: true },
  });
  assert.equal(afterActiveDelete.presetId, null);
  assert.deepEqual(afterActiveDelete.filters, DEFAULT_TRAFFIC_FILTER_STATE);
  assert.equal(hasSensitiveTrafficFilterText(afterActiveDelete.filters), false);

  const searchAfterDelete = serializeTrafficFiltersToSearch(afterActiveDelete.filters, afterActiveDelete.presetId);
  assert.equal(searchAfterDelete, "");
  assert.equal(searchAfterDelete.includes(fakeQuery), false);
  assert.equal(searchAfterDelete.includes(fakeBody), false);

  // Even if the preset was deselected before deletion, matching sensitive text is still scrubbed.
  const afterDeselectedDelete = clearDeletedPresetFromState(activeState, null, {
    id: 12,
    filters: { q: fakeQuery, body: fakeBody },
  });
  assert.equal(afterDeselectedDelete.presetId, null);
  assert.equal(afterDeselectedDelete.filters.query, "");
  assert.equal(afterDeselectedDelete.filters.body, "");
  assert.equal(afterDeselectedDelete.filters.host, "api.acme.test");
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
