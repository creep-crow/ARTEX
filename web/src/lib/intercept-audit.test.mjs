import {
  applyInterceptDecisionResponse,
  approvalStatusLabel,
  buildInterceptFilterParams,
  canActOnInterceptCard,
  containsRedactedPlaceholder,
  effectiveActionLabel,
  localDateTimeToRfc3339,
  MAX_RATIONALE_LENGTH,
  REDACTED_PLACEHOLDER,
  resolutionTypeLabel,
  resolveApprovalAttribution,
  resolveEffectiveAction,
  resolveRuleRevocationInfo,
  resolveTimeoutEffectiveAction,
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

test("synthetic fixture attribution exposes decided_by_role and decided_by_id for human decisions", () => {
  const synthCases = [
    {
      id: "SYNTH-APR-9002",
      row: {
        decided_by: "reviewer-01@example.invalid",
        decided_by_role: "reviewer",
        decided_by_id: "usr-synth-rev-01",
      },
      wantRole: "reviewer",
      wantId: "usr-synth-rev-01",
    },
    {
      id: "SYNTH-APR-9003",
      row: {
        decided_by: "reviewer-02@example.invalid",
        decided_by_role: "reviewer",
        decided_by_id: "usr-synth-rev-02",
      },
      wantRole: "reviewer",
      wantId: "usr-synth-rev-02",
    },
    {
      id: "SYNTH-APR-9006",
      row: { decided_by: "admin-01@example.invalid", decided_by_role: "admin", decided_by_id: "usr-synth-adm-01" },
      wantRole: "admin",
      wantId: "usr-synth-adm-01",
    },
  ];
  for (const tc of synthCases) {
    const attr = resolveApprovalAttribution(tc.row);
    assert.equal(attr.decidedByRole, tc.wantRole, `${tc.id} role`);
    assert.equal(attr.decidedById, tc.wantId, `${tc.id} id`);
    assert.equal(attr.decidedBy, tc.row.decided_by, `${tc.id} decided_by`);
  }
});

test("synthetic timeout case SYNTH-APR-9004 exposes effective_action for table and detail views", () => {
  const synthTimeout = { status: "timeout", effective_action: "deny" };
  assert.equal(resolveTimeoutEffectiveAction(synthTimeout), "deny");
  assert.equal(resolveEffectiveAction(synthTimeout), "deny");
  assert.equal(effectiveActionLabel("deny"), "拒绝");
  assert.equal(effectiveActionLabel("allow"), "允许");

  // Non-timeout records should not render a timeout-only badge.
  assert.equal(resolveTimeoutEffectiveAction({ status: "allowed", effective_action: "allow" }), "");
});

test("synthetic revoked backing rule SYNTH-RULE-7001 is surfaced without altering SYNTH-APR-9002 outcome", () => {
  const synthApr9002 = {
    status: "allowed",
    rule_status: "revoked",
    rule_revoked_at: "2026-07-26T12:00:00Z",
    rule_revoked_by: "admin-01@example.invalid",
    rule_revocation_reason: "Retired SYNTH-RULE-7001",
  };
  const info = resolveRuleRevocationInfo(synthApr9002);
  assert.equal(synthApr9002.status, "allowed");
  assert.equal(info.revoked, true);
  assert.equal(info.status, "revoked");
  assert.equal(info.revokedAt, "2026-07-26T12:00:00Z");
  assert.equal(info.revokedBy, "admin-01@example.invalid");
  assert.equal(info.reason, "Retired SYNTH-RULE-7001");

  const activeInfo = resolveRuleRevocationInfo({ rule_status: "active" });
  assert.equal(activeInfo.revoked, false);
});

test("canActOnInterceptCard blocks buttons during loading, error, finalized, and inherited states", () => {
  const synthFixtures = [
    { id: "SYNTH-APR-9001", status: "pending", resolution_type: "", inherited: false, canAct: true },
    { id: "SYNTH-APR-9002", status: "allowed", resolution_type: "human_approved", inherited: true, canAct: false },
    { id: "SYNTH-APR-9003", status: "denied", resolution_type: "human_denied", inherited: false, canAct: false },
    { id: "SYNTH-APR-9004", status: "timeout", resolution_type: "timeout", inherited: false, canAct: false },
    { id: "SYNTH-APR-9005", status: "pending", resolution_type: "", inherited: true, canAct: false },
    { id: "SYNTH-APR-9006", status: "allowed", resolution_type: "auto_allowed", inherited: false, canAct: false },
    { id: "SYNTH-APR-9007", status: "denied", resolution_type: "canceled", inherited: false, canAct: false },
  ];

  for (const fx of synthFixtures) {
    // Loading and error must never allow decision actions.
    assert.equal(canActOnInterceptCard("loading", fx, fx.inherited), false, `${fx.id} loading`);
    assert.equal(canActOnInterceptCard("error", fx, fx.inherited), false, `${fx.id} error`);
    assert.equal(canActOnInterceptCard("ready", null, fx.inherited), false, `${fx.id} null record`);
    // Ready state allows actions only when pending and not inherited.
    assert.equal(canActOnInterceptCard("ready", fx, fx.inherited), fx.canAct, `${fx.id} ready`);
  }
});

test("approvalStatusLabel and resolutionTypeLabel distinguish canceled from human denial", () => {
  // SYNTH-APR-9002: inherited human approved
  assert.equal(approvalStatusLabel("allowed"), "已允许");
  assert.equal(resolutionTypeLabel("human_approved"), "人工允许");
  // SYNTH-APR-9003: human denied
  assert.equal(approvalStatusLabel("denied"), "已拒绝");
  assert.equal(resolutionTypeLabel("human_denied"), "人工拒绝");
  // SYNTH-APR-9004: timeout
  assert.equal(approvalStatusLabel("timeout"), "已超时");
  assert.equal(resolutionTypeLabel("timeout"), "审批超时");
  // SYNTH-APR-9007: canceled (must show both 已拒绝 and 已取消, distinct from 人工拒绝)
  assert.equal(approvalStatusLabel("denied"), "已拒绝");
  assert.equal(resolutionTypeLabel("canceled"), "已取消");
  assert.notEqual(resolutionTypeLabel("canceled"), resolutionTypeLabel("human_denied"));
});

test("applyInterceptDecisionResponse populates verified decided_by, decided_by_role, and resolution_type", () => {
  const pending = {
    id: 9001,
    agent_name: "worker",
    tool_name: "Bash",
    tool_input: { command: "echo SYNTH-APR-9001" },
    status: "pending",
    reason: "rule ask",
    created_at: "2026-07-26T08:00:00Z",
    conv_title: "Synthetic Conv",
    conv_agent_key: "pentest",
    rule_name: "SYNTH-APR Bash Guard",
  };
  const updated = applyInterceptDecisionResponse(
    pending,
    "allowed",
    "Verified read-only command",
    {
      ok: true,
      decision: "allowed",
      decided_by: "reviewer-alex@example.invalid",
      decided_by_id: "usr-synth-01",
      decided_by_email: "reviewer-alex@example.invalid",
      decided_by_role: "reviewer",
      rationale: "Verified read-only command",
      decision_justification: "Verified read-only command",
    },
    "2026-07-26T08:01:00Z",
  );
  assert.equal(updated.status, "allowed");
  assert.equal(updated.resolution_type, "human_approved");
  assert.equal(updated.decided_by, "reviewer-alex@example.invalid");
  assert.equal(updated.decided_by_role, "reviewer");
  assert.equal(updated.rule_name, "SYNTH-APR Bash Guard");
  assert.equal(updated.decided_at, "2026-07-26T08:01:00Z");
});
