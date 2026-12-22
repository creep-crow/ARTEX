import {
  appendTaskUploads,
  countExecutionModelOverrides,
  countScopeSafetyOverrides,
  isCurrentDraftSession,
  normalizePlanHeartbeatMinutes,
  normalizePlanHeartbeatSeconds,
  normalizeTaskTimeoutMinutes,
  normalizeTaskTimeoutSeconds,
  UPLOAD_MARKER,
  validateCreateTaskFields,
} from "./create-task-form.ts";
import { formatBytes } from "./format.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("validateCreateTaskFields reports missing description and goal independently", () => {
  assert.deepEqual(validateCreateTaskFields({ description: "", goal: "" }), {
    description: "请填写任务描述",
    goal: "请填写测试目标",
  });
  assert.deepEqual(validateCreateTaskFields({ description: "测试 example.com", goal: "   " }), {
    goal: "请填写测试目标",
  });
  assert.deepEqual(validateCreateTaskFields({ description: "\n\t", goal: "排查高危漏洞" }), {
    description: "请填写任务描述",
  });
  assert.deepEqual(validateCreateTaskFields({ description: "测试 example.com", goal: "排查高危漏洞" }), {});
});

test("appendTaskUploads preserves UPLOAD_MARKER and bullet format without internal jargon", () => {
  const first = appendTaskUploads(
    "测试目标站点",
    [{ path: "uploads/a.txt", abs: "/tmp/drafts/1/a.txt", name: "a.txt", size: 1024 }],
    formatBytes,
  );
  assert.ok(first.includes(UPLOAD_MARKER));
  assert.ok(first.includes("- /tmp/drafts/1/a.txt（1.0 KB）"));
  assert.equal(first.includes("worker"), false);
  assert.equal(first.includes("Read/Bash"), false);

  const second = appendTaskUploads(
    first,
    [{ path: "uploads/b.txt", abs: "/tmp/drafts/1/b.txt", name: "b.txt", size: 512 }],
    formatBytes,
  );
  assert.equal(second.split(UPLOAD_MARKER).length - 1, 1);
  assert.ok(second.includes("- /tmp/drafts/1/a.txt（1.0 KB）"));
  assert.ok(second.includes("- /tmp/drafts/1/b.txt（512 B）"));
});

test("countScopeSafetyOverrides counts active companies, source tasks, intercept rules, and rewrite rules", () => {
  assert.equal(
    countScopeSafetyOverrides({
      companyIDs: [],
      sourceTaskIDs: [],
      interceptRules: [{ pattern: "   " }],
      rewriteRules: [{ scope_pattern: "" }],
    }),
    0,
  );

  assert.equal(
    countScopeSafetyOverrides({
      companyIDs: [1, 2],
      sourceTaskIDs: ["task-1"],
      interceptRules: [{ pattern: "admin.example.com" }, { pattern: "  " }],
      rewriteRules: [{ scope_pattern: "*.example.com" }],
    }),
    5,
  );
});

test("countExecutionModelOverrides ignores defaults and counts active overrides", () => {
  assert.equal(
    countExecutionModelOverrides({
      llmProfileIDs: [],
      timeoutMin: "",
      heartbeatMin: "10",
      seedFirstIntent: false,
      coverageEnabled: true,
    }),
    0,
  );

  assert.equal(
    countExecutionModelOverrides({
      llmProfileIDs: ["1", "2"],
      timeoutMin: "60",
      heartbeatMin: "15",
      seedFirstIntent: true,
      coverageEnabled: false,
    }),
    6,
  );
});

test("normalizeTaskTimeout and normalizePlanHeartbeat clamp and floor consistently for submission and override counts", () => {
  assert.equal(normalizeTaskTimeoutMinutes(""), 0);
  assert.equal(normalizeTaskTimeoutMinutes("0.5"), 0);
  assert.equal(normalizeTaskTimeoutMinutes("-10"), 0);
  assert.equal(normalizeTaskTimeoutMinutes("Infinity"), 0);
  assert.equal(normalizeTaskTimeoutMinutes("45.9"), 45);
  assert.equal(normalizeTaskTimeoutSeconds("45.9"), 45 * 60);

  assert.equal(normalizePlanHeartbeatMinutes(""), 10);
  assert.equal(normalizePlanHeartbeatMinutes("0"), 10);
  assert.equal(normalizePlanHeartbeatMinutes("-5"), 10);
  assert.equal(normalizePlanHeartbeatMinutes("5"), 10);
  assert.equal(normalizePlanHeartbeatMinutes("10.9"), 10);
  assert.equal(normalizePlanHeartbeatMinutes("Infinity"), 10);
  assert.equal(normalizePlanHeartbeatMinutes("15.7"), 15);
  assert.equal(normalizePlanHeartbeatSeconds("5"), 600);
  assert.equal(normalizePlanHeartbeatSeconds("15.7"), 15 * 60);

  assert.equal(
    countExecutionModelOverrides({
      llmProfileIDs: [],
      timeoutMin: "0.5",
      heartbeatMin: "5",
      seedFirstIntent: false,
      coverageEnabled: true,
    }),
    0,
  );

  assert.equal(
    countExecutionModelOverrides({
      llmProfileIDs: [],
      timeoutMin: "",
      heartbeatMin: "10.9",
      seedFirstIntent: false,
      coverageEnabled: true,
    }),
    0,
  );
});

test("isCurrentDraftSession rejects stale uploads and create responses after draft reset or cancel", () => {
  assert.equal(isCurrentDraftSession(1, 1), true);
  assert.equal(isCurrentDraftSession(2, 1), false);
});
