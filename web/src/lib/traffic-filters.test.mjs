import {
  buildExclusionChips,
  buildTrafficPageUrl,
  buildTrafficQueryRequest,
  canCreateTrafficPreset,
  canEditTrafficPreset,
  clearDeletedPresetFromState,
  countExclusions,
  DEFAULT_TRAFFIC_FILTER_STATE,
  filterConfigToState,
  getSavePresetDialogDefaults,
  hasAnyTrafficFilter,
  hasSensitiveTrafficFilterText,
  parseTrafficFiltersFromSearch,
  serializeTrafficFiltersToSearch,
  stateToFilterConfig,
} from "./traffic-filters.ts";
import assert from "node:assert/strict";
import test from "node:test";

function assertNoRawOrEncodedSecret(target, secret, label) {
  const variants = [
    secret,
    encodeURIComponent(secret),
    new URLSearchParams({ v: secret }).toString().slice(2), // form-urlencoded (+ for spaces)
  ];
  for (const variant of variants) {
    assert.equal(target.includes(variant), false, `${label} must not contain sensitive term variant: ${variant}`);
  }
}

test("traffic filter URLs (address bar, share link, and backend request URL) omit sensitive query/body in raw and encoded forms", () => {
  const fakeQuery = "FAKE_SENSITIVE_QUERY 9981&k=a+b/c%20d";
  const fakeBody = "FAKE_SENSITIVE_BODY 7742=x&y+z/end";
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

  // 1. Address bar URL (unsaved and active-preset states)
  const unsavedAddressBarUrl = buildTrafficPageUrl("/function/traffic", original, null);
  const presetAddressBarUrl = buildTrafficPageUrl("/function/traffic", original, 7);
  for (const [label, url] of [
    ["unsaved address bar URL", unsavedAddressBarUrl],
    ["preset address bar URL", presetAddressBarUrl],
  ]) {
    assertNoRawOrEncodedSecret(url, fakeQuery, label);
    assertNoRawOrEncodedSecret(url, fakeBody, label);
    assert.equal(url.includes("q="), false, `${label} must not contain q=`);
    assert.equal(url.includes("body="), false, `${label} must not contain body=`);
  }

  // 2. Shareable link (serialized query string and full link)
  const unsavedShareSearch = serializeTrafficFiltersToSearch(original, null);
  const presetShareSearch = serializeTrafficFiltersToSearch(original, 7);
  const shareLink = `https://artex.example/function/traffic?${presetShareSearch}`;
  for (const [label, target] of [
    ["unsaved share query", unsavedShareSearch],
    ["preset share query", presetShareSearch],
    ["shareable link", shareLink],
  ]) {
    assertNoRawOrEncodedSecret(target, fakeQuery, label);
    assertNoRawOrEncodedSecret(target, fakeBody, label);
    assert.equal(target.includes("q="), false, `${label} must not contain q=`);
    assert.equal(target.includes("body="), false, `${label} must not contain body=`);
  }

  // 3. Backend request URL uses POST /traffic/query with JSON body (no sensitive terms in URL)
  const req = buildTrafficQueryRequest(0, 100, original.host, original.method, original.query, {
    body: original.body,
    path: original.path,
    status: original.status,
    respMin: original.respMin,
    respMax: original.respMax,
    mimeTypes: original.mimeTypes,
    hideStatic: original.hideStatic,
    inScope: original.inScope,
    scopeTaskId: original.scopeTaskId,
    excludeHosts: original.excludeHosts,
    excludePaths: original.excludePaths,
    excludeStatus: original.excludeStatus,
    excludeMimes: original.excludeMimes,
  });
  const backendRequestUrl = `/api${req.path}`;
  assert.equal(req.method, "POST");
  assert.equal(backendRequestUrl, "/api/traffic/query");
  assertNoRawOrEncodedSecret(backendRequestUrl, fakeQuery, "backend request URL");
  assertNoRawOrEncodedSecret(backendRequestUrl, fakeBody, "backend request URL");
  assert.equal(req.body.q, fakeQuery);
  assert.equal(req.body.body, fakeBody);
  assert.equal(req.body.resp_min, 100);
  assert.equal(req.body.resp_max, 5000);
  assert.equal(req.body.scope_task_id, 42);

  // Structural params still round-trip via share/address bar URL
  const parsed = parseTrafficFiltersFromSearch(`?${presetShareSearch}`);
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

test("preset edit permissions and save dialog defaults protect another operator's shared preset", () => {
  const aliceId = "usr-alice-001";
  const bobId = "usr-bob-002";

  const builtinPreset = {
    builtin: true,
    owner: "",
    name: "隐藏静态资源",
    description: "内置",
    visibility: "shared",
  };
  const aliceSharedPreset = {
    builtin: false,
    owner: aliceId,
    name: "Alice 共享 API",
    description: "由 Alice 共享",
    visibility: "shared",
  };
  const bobPrivatePreset = {
    builtin: false,
    owner: bobId,
    name: "Bob 私有视图",
    description: "Bob 自己创建",
    visibility: "private",
  };

  // Operators and admins can create presets; reviewers cannot.
  assert.equal(canCreateTrafficPreset("operator"), true);
  assert.equal(canCreateTrafficPreset("admin"), true);
  assert.equal(canCreateTrafficPreset("reviewer"), false);

  // Built-in presets are never editable.
  assert.equal(canEditTrafficPreset(builtinPreset, aliceId, "admin"), false);

  // Alice can edit her own shared preset; Bob cannot edit Alice's shared preset.
  assert.equal(canEditTrafficPreset(aliceSharedPreset, aliceId, "operator"), true);
  assert.equal(canEditTrafficPreset(aliceSharedPreset, bobId, "operator"), false);
  assert.equal(canEditTrafficPreset(aliceSharedPreset, bobId, "admin"), false);

  // Reviewers cannot edit even if owner matches.
  assert.equal(canEditTrafficPreset(aliceSharedPreset, aliceId, "reviewer"), false);

  // Bob opening Save Dialog while viewing Alice's shared preset defaults to saving his own private copy.
  const bobSaveDefaults = getSavePresetDialogDefaults(aliceSharedPreset, bobId, "operator");
  assert.deepEqual(bobSaveDefaults, {
    canOverwrite: false,
    overwrite: false,
    name: "Alice 共享 API (副本)",
    description: "由 Alice 共享",
    visibility: "private",
    isOthersShared: true,
  });

  // Bob opening Save Dialog while viewing his own preset defaults to updating it.
  const bobOwnDefaults = getSavePresetDialogDefaults(bobPrivatePreset, bobId, "operator");
  assert.deepEqual(bobOwnDefaults, {
    canOverwrite: true,
    overwrite: true,
    name: "Bob 私有视图",
    description: "Bob 自己创建",
    visibility: "private",
    isOthersShared: false,
  });

  // Built-in preset defaults to creating a blank new private preset.
  const builtinDefaults = getSavePresetDialogDefaults(builtinPreset, bobId, "operator");
  assert.deepEqual(builtinDefaults, {
    canOverwrite: false,
    overwrite: false,
    name: "",
    description: "",
    visibility: "private",
    isOthersShared: false,
  });
});
