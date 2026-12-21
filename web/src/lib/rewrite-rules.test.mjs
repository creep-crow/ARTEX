import {
  formatRewriteMatchSummary,
  inferScopeType,
  isSensitiveRewriteKey,
  maskSecretValue,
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

test("masks secret values while preserving scheme or cookie prefix", () => {
  assert.equal(maskSecretValue("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"), "Bearer ••••••••");
  assert.equal(maskSecretValue("session_id=abcdef123456"), "session_id=••••••••");
  assert.equal(maskSecretValue("raw-secret-value"), "••••••••");
});

test("formats masked and revealed summaries accurately", () => {
  const authRule = {
    section: "request_header",
    action: "set",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "",
    replace_value: "Bearer super-secret-jwt",
  };
  assert.equal(formatRewriteMatchSummary(authRule, false), "Authorization: Bearer ••••••••");
  assert.equal(formatRewriteMatchSummary(authRule, true), "Authorization: Bearer super-secret-jwt");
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
