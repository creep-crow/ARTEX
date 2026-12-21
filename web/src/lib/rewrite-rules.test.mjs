import {
  addDraftVisibilityRow,
  buildRewriteRuleUpdatePayload,
  createDraftVisibilityState,
  createRevealRequestGuard,
  formatRewriteMatchSummary,
  inferScopeType,
  isSensitiveRewriteKey,
  isSensitiveRewriteRule,
  maskSecretValue,
  removeDraftVisibilityRow,
  sanitizeRewriteRuleFields,
  syncDraftVisibilityState,
  toggleDraftVisibilityRow,
  validateRewriteRuleClient,
} from "./rewrite-rules.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("detects sensitive headers and query keys", () => {
  assert.equal(isSensitiveRewriteKey("request_header", "Authorization"), true);
  assert.equal(isSensitiveRewriteKey("request_header", "Cookie"), true);
  assert.equal(isSensitiveRewriteKey("request_header", "X-API-Key"), true);
  assert.equal(isSensitiveRewriteKey("request_query", "access_token"), true);
  assert.equal(isSensitiveRewriteKey("request_header", "X-Bug-Bounty-Researcher"), false);
  assert.equal(isSensitiveRewriteKey("request_body", "Authorization"), false);
});

test("masks secret values completely without inferring public prefixes", () => {
  // Fictitious values including scheme prefixes, cookie-style '=', and trailing '=' placeholders.
  assert.equal(maskSecretValue("Bearer dummy-jwt-001"), "••••••••");
  assert.equal(maskSecretValue("session_id=dummy-val-001"), "••••••••");
  assert.equal(maskSecretValue("dGVzdA=="), "••••••••");
  assert.equal(maskSecretValue("abc123="), "••••••••");
  assert.equal(maskSecretValue("raw-dummy-secret"), "••••••••");
  assert.equal(maskSecretValue(""), "");
});

test("formats masked and revealed summaries without leaking old or new sensitive content", () => {
  const authSetRule = {
    section: "request_header",
    action: "set",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "",
    replace_value: "Bearer fake-token-001",
  };
  assert.equal(formatRewriteMatchSummary(authSetRule, false), "Authorization: ••••••••");
  assert.equal(formatRewriteMatchSummary(authSetRule, true), "Authorization: Bearer fake-token-001");

  // Sensitive replace rule: neither old match_pattern nor new replace_value may appear while hidden.
  const cookieReplaceRule = {
    section: "request_header",
    action: "replace",
    match_key: "Cookie",
    match_mode: "string",
    match_pattern: "old-fake-sid=",
    replace_value: "new-fake-sid=",
  };
  const maskedReplace = formatRewriteMatchSummary(cookieReplaceRule, false);
  assert.equal(maskedReplace, "Cookie: •••••••• → ••••••••");
  assert.equal(maskedReplace.includes("old-fake-sid"), false);
  assert.equal(maskedReplace.includes("new-fake-sid"), false);
  assert.equal(formatRewriteMatchSummary(cookieReplaceRule, true), "Cookie: old-fake-sid= → new-fake-sid=");

  // Sensitive replace rule with only match_pattern (clearing a secret substring).
  const stripOldSecret = {
    section: "request_query",
    action: "replace",
    match_key: "access_token",
    match_mode: "string",
    match_pattern: "legacy-dummy-token",
    replace_value: "",
  };
  assert.equal(isSensitiveRewriteRule(stripOldSecret), true);
  const maskedStrip = formatRewriteMatchSummary(stripOldSecret, false);
  assert.equal(maskedStrip, "access_token: •••••••• → ");
  assert.equal(maskedStrip.includes("legacy-dummy-token"), false);

  // Server-redacted rule (empty plaintext fields, metadata flags set).
  const redactedFromServer = {
    section: "request_header",
    action: "replace",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "",
    replace_value: "",
    sensitive: true,
    has_match_pattern: true,
    has_replace_value: true,
  };
  assert.equal(isSensitiveRewriteRule(redactedFromServer), true);
  assert.equal(formatRewriteMatchSummary(redactedFromServer, false), "Authorization: •••••••• → ••••••••");
});

test("draft row visibility does not leak across delete, add, reorder, or replace", () => {
  const rowA = { scope_pattern: "a.example.test", replace_value: "dummy-secret-A" };
  const rowB = { scope_pattern: "b.example.test", replace_value: "dummy-secret-B" };
  const initial = [rowA, rowB];

  // Reveal row A only.
  let state = createDraftVisibilityState(initial);
  state = toggleDraftVisibilityRow(state, state.keys[0]);
  assert.equal(state.revealed.has(state.keys[0]), true);
  assert.equal(state.revealed.has(state.keys[1]), false);

  // Delete row A -> row B moves to index 0 and MUST remain hidden.
  const afterDelete = [rowB];
  state = removeDraftVisibilityRow(state, 0, afterDelete);
  assert.equal(state.keys.length, 1);
  assert.equal(state.revealed.has(state.keys[0]), false);

  // Reveal B, then add C -> C defaults to hidden while B stays revealed.
  state = toggleDraftVisibilityRow(state, state.keys[0]);
  const rowC = { scope_pattern: "c.example.test", replace_value: "dummy-secret-C" };
  const afterAdd = [rowB, rowC];
  state = addDraftVisibilityRow(state, afterAdd);
  assert.equal(state.revealed.has(state.keys[0]), true);
  assert.equal(state.revealed.has(state.keys[1]), false);

  // External reorder / replacement resets all rows to hidden.
  const reordered = [rowC, rowB];
  state = syncDraftVisibilityState(state, reordered);
  assert.equal(state.revealed.size, 0);
  assert.equal(state.revealed.has(state.keys[0]), false);
  assert.equal(state.revealed.has(state.keys[1]), false);
});

test("sanitizes unused fields when switching action or section", () => {
  const switchedToRemove = sanitizeRewriteRuleFields({
    section: "request_header",
    action: "remove",
    match_key: "Authorization",
    match_mode: "regex",
    match_pattern: "old-dummy-.*",
    replace_value: "Bearer stale-dummy-secret",
  });
  assert.equal(switchedToRemove.replace_value, "");
  assert.equal(switchedToRemove.match_pattern, "");
  assert.equal(switchedToRemove.match_mode, "string");

  const switchedToSet = sanitizeRewriteRuleFields({
    section: "request_header",
    action: "set",
    match_key: "Cookie",
    match_mode: "regex",
    match_pattern: "old-dummy-cookie",
    replace_value: "sid=new-dummy-cookie",
  });
  assert.equal(switchedToSet.match_pattern, "");
  assert.equal(switchedToSet.match_mode, "string");
  assert.equal(switchedToSet.replace_value, "sid=new-dummy-cookie");

  const switchedToBody = sanitizeRewriteRuleFields({
    section: "request_body",
    action: "replace",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "foo",
    replace_value: "bar",
  });
  assert.equal(switchedToBody.match_key, "");
});

test("buildRewriteRuleUpdatePayload omits untouched redacted secrets on non-secret edits", () => {
  const editing = {
    id: 42,
    name: "Staging Auth",
    priority: 10,
    enabled: true,
    scope_type: "exact_host",
    scope_pattern: "api.example.test",
    methods: [],
    section: "request_header",
    action: "set",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "",
    replace_value: "",
    sensitive: true,
    has_match_pattern: false,
    has_replace_value: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  };

  // Editing only name/priority leaves replace_value omitted so backend keeps stored secret.
  const keepPayload = buildRewriteRuleUpdatePayload(
    { ...editing, name: "Staging Auth Renamed", priority: 20 },
    editing,
    { matchPattern: false, replaceValue: false },
  );
  assert.equal("replace_value" in keepPayload, false);
  assert.equal(keepPayload.name, "Staging Auth Renamed");

  // Explicitly typing a new secret includes replace_value.
  const rotatePayload = buildRewriteRuleUpdatePayload(
    { ...editing, replace_value: "Bearer rotated-dummy-002" },
    editing,
    { matchPattern: false, replaceValue: true },
  );
  assert.equal(rotatePayload.replace_value, "Bearer rotated-dummy-002");

  // Switching action to remove explicitly clears replace_value.
  const removePayload = buildRewriteRuleUpdatePayload(
    { ...editing, action: "remove", replace_value: "Bearer stale-dummy" },
    editing,
    { matchPattern: false, replaceValue: false },
  );
  assert.equal(removePayload.replace_value, "");

  // Renaming a sensitive key to a non-sensitive key explicitly sends replace_value
  // instead of omitting it, preventing backend carryover of the old secret.
  const renameToPlainPayload = buildRewriteRuleUpdatePayload(
    { ...editing, match_key: "X-Plain-Header", replace_value: "" },
    editing,
    { matchPattern: false, replaceValue: false },
  );
  assert.equal("replace_value" in renameToPlainPayload, true);
  assert.equal(renameToPlainPayload.replace_value, "");
});

test("RevealRequestGuard invalidates stale reveal responses across close, switch, and reopen", async () => {
  const guard = createRevealRequestGuard();
  let form = { id: 1, replace_value: "" };
  let showSecret = false;
  let secretLoaded = false;

  const startReveal = (expectedValue) => {
    const token = guard.begin();
    let resolveReq;
    const promise = new Promise((resolve) => {
      resolveReq = () => {
        if (!guard.isCurrent(token)) {
          resolve("ignored");
          return;
        }
        form = { ...form, replace_value: expectedValue };
        secretLoaded = true;
        showSecret = true;
        resolve("applied");
      };
    });
    return { promise, resolveReq };
  };

  // 1. Start reveal on Rule A, then close drawer before response returns.
  const delayedA = startReveal("Bearer dummy-secret-A");
  guard.invalidate(); // Drawer closed
  form = { id: 0, replace_value: "" };
  showSecret = false;
  secretLoaded = false;

  assert.equal(await (delayedA.resolveReq(), delayedA.promise), "ignored");
  assert.equal(form.replace_value, "");
  assert.equal(showSecret, false);
  assert.equal(secretLoaded, false);

  // 2. Reopen Rule A, start reveal, switch to Rule B before Rule A resolves.
  guard.invalidate(); // Open Rule A
  form = { id: 1, replace_value: "" };
  const delayedA2 = startReveal("Bearer dummy-secret-A");

  guard.invalidate(); // Switch to Rule B
  form = { id: 2, replace_value: "" };
  showSecret = false;
  secretLoaded = false;
  const currentB = startReveal("Bearer dummy-secret-B");

  assert.equal(await (delayedA2.resolveReq(), delayedA2.promise), "ignored");
  assert.equal(form.id, 2);
  assert.equal(form.replace_value, "");
  assert.equal(showSecret, false);

  assert.equal(await (currentB.resolveReq(), currentB.promise), "applied");
  assert.equal(form.replace_value, "Bearer dummy-secret-B");
  assert.equal(showSecret, true);
  assert.equal(secretLoaded, true);

  // 3. Close and reopen the SAME Rule B while an older reveal is in flight.
  guard.invalidate(); // Close
  guard.invalidate(); // Reopen Rule B
  form = { id: 2, replace_value: "" };
  showSecret = false;
  secretLoaded = false;
  const staleReopen = startReveal("Bearer dummy-secret-B-old");
  guard.invalidate(); // Close & reopen again before staleReopen finishes
  assert.equal(await (staleReopen.resolveReq(), staleReopen.promise), "ignored");
  assert.equal(form.replace_value, "");
  assert.equal(showSecret, false);
});

test("infers host scope types from pattern input", () => {
  assert.equal(inferScopeType("*.acme.com", "exact_host"), "wildcard_host");
  assert.equal(inferScopeType("^https://api\\.acme\\.com/v1/", "exact_host"), "url_regex");
  assert.equal(inferScopeType("api.acme.com", "wildcard_host"), "exact_host");
});

test("validates required scope and regex syntax on client", () => {
  assert.ok(
    validateRewriteRuleClient({
      name: "Bad",
      priority: 10,
      enabled: true,
      scope_type: "exact_host",
      scope_pattern: "",
      methods: [],
      section: "request_header",
      action: "set",
      match_key: "X-Test",
      match_mode: "string",
      match_pattern: "",
      replace_value: "1",
    }),
  );

  assert.ok(
    validateRewriteRuleClient({
      name: "Invalid regex",
      priority: 10,
      enabled: true,
      scope_type: "url_regex",
      scope_pattern: "[unclosed",
      methods: [],
      section: "request_header",
      action: "set",
      match_key: "X-Test",
      match_mode: "string",
      match_pattern: "",
      replace_value: "1",
    }),
  );

  assert.equal(
    validateRewriteRuleClient({
      name: "Valid",
      priority: 10,
      enabled: true,
      scope_type: "wildcard_host",
      scope_pattern: "*.acme.com",
      methods: ["GET"],
      section: "request_header",
      action: "set",
      match_key: "Authorization",
      match_mode: "string",
      match_pattern: "",
      replace_value: "Bearer tok",
    }),
    null,
  );
});
