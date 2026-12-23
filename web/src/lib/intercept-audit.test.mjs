import {
  buildInterceptFilterParams,
  containsRedactedPlaceholder,
  localDateTimeToRfc3339,
  MAX_RATIONALE_LENGTH,
  REDACTED_PLACEHOLDER,
  resolutionTypeLabel,
  sanitizeCsvCell,
  validateApprovalRationale,
} from "./intercept-audit.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("containsRedactedPlaceholder detects [REDACTED] in nested strings, arrays, and objects", () => {
  assert.equal(containsRedactedPlaceholder(null), false);
  assert.equal(containsRedactedPlaceholder(undefined), false);
  assert.equal(containsRedactedPlaceholder(123), false);
  assert.equal(containsRedactedPlaceholder("plain text"), false);
  assert.equal(containsRedactedPlaceholder(`Authorization: Bearer ${REDACTED_PLACEHOLDER}`), true);
  assert.equal(containsRedactedPlaceholder({ command: "echo ok", headers: { auth: REDACTED_PLACEHOLDER } }), true);
  assert.equal(containsRedactedPlaceholder([{ text: "safe" }, { text: `token=${REDACTED_PLACEHOLDER}` }]), true);
  assert.equal(containsRedactedPlaceholder({ command: "echo ok", count: 2 }), false);
});

test("validateApprovalRationale rejects empty, whitespace, and oversized strings", () => {
  assert.equal(validateApprovalRationale("").valid, false);
  assert.equal(validateApprovalRationale("   \n\t ").valid, false);
  assert.equal(validateApprovalRationale("a".repeat(MAX_RATIONALE_LENGTH + 1)).valid, false);

  const ok = validateApprovalRationale("  Verified read-only command  ");
  assert.equal(ok.valid, true);
  assert.equal(ok.trimmed, "Verified read-only command");
  assert.equal(ok.length, "Verified read-only command".length);
});

test("buildInterceptFilterParams serializes all audit filter facets", () => {
  const params = buildInterceptFilterParams(
    {
      status: "allowed",
      decision_source: "rule",
      resolution_type: "human_approved",
      tool_name: " Bash ",
      decided_by: " synthetic-reviewer-01 ",
      from: "2026-07-25T00:00:00.000Z",
      to: "2026-07-26T23:59:59.000Z",
    },
    { format: "csv" },
  );
  assert.equal(params.get("format"), "csv");
  assert.equal(params.get("status"), "allowed");
  assert.equal(params.get("decision_source"), "rule");
  assert.equal(params.get("resolution_type"), "human_approved");
  assert.equal(params.get("tool_name"), "Bash");
  assert.equal(params.get("decided_by"), "synthetic-reviewer-01");
  assert.equal(params.get("from"), "2026-07-25T00:00:00.000Z");
  assert.equal(params.get("to"), "2026-07-26T23:59:59.000Z");
});

test("sanitizeCsvCell neutralizes formula injection prefixes", () => {
  assert.equal(sanitizeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(sanitizeCsvCell("+1+1"), "'+1+1");
  assert.equal(sanitizeCsvCell("-2+3"), "'-2+3");
  assert.equal(sanitizeCsvCell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
  assert.equal(sanitizeCsvCell("  =HYPERLINK()"), "'  =HYPERLINK()");
  assert.equal(sanitizeCsvCell("safe rationale"), "safe rationale");
});

test("resolutionTypeLabel and localDateTimeToRfc3339 handle known and empty values", () => {
  assert.equal(resolutionTypeLabel("human_approved"), "人工允许");
  assert.equal(resolutionTypeLabel("canceled"), "已取消");
  assert.equal(resolutionTypeLabel(""), "");
  assert.equal(localDateTimeToRfc3339(""), undefined);
  assert.equal(localDateTimeToRfc3339("not-a-date"), undefined);
  const iso = localDateTimeToRfc3339("2026-07-26T08:00");
  assert.ok(iso?.endsWith("Z"));
});
