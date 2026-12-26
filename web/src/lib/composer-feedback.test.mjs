import {
  evaluatePendingWorkerSend,
  shouldShowBlockedSubmitNotice,
  shouldTriggerBlockedSubmit,
} from "./composer-feedback.ts";
import assert from "node:assert/strict";
import test from "node:test";

// Mirrors isBtwCommand in web/src/lib/side-questions.ts.
const isBtw = (text) => /^\/btw(?:\s|$)/.test(text.trim());

test("shouldTriggerBlockedSubmit triggers only for non-empty non-/btw drafts while running", () => {
  assert.equal(shouldTriggerBlockedSubmit({ running: true, value: "请换个方向扫描", isBtw: false }), true);
  assert.equal(shouldTriggerBlockedSubmit({ running: true, value: "   ", isBtw: false }), false);
  assert.equal(shouldTriggerBlockedSubmit({ running: true, value: "", isBtw: false }), false);
  assert.equal(
    shouldTriggerBlockedSubmit({ running: true, value: "/btw 当前进度如何", isBtw: isBtw("/btw 当前进度如何") }),
    false,
  );
  assert.equal(shouldTriggerBlockedSubmit({ running: true, value: "/btw", isBtw: isBtw("/btw") }), false);
  assert.equal(
    shouldTriggerBlockedSubmit({ running: true, value: "/btwx 不是旁路", isBtw: isBtw("/btwx 不是旁路") }),
    true,
  );
  assert.equal(shouldTriggerBlockedSubmit({ running: false, value: "正常消息", isBtw: false }), false);
  assert.equal(shouldTriggerBlockedSubmit({ running: true, value: "正常消息", isBtw: false, sending: true }), false);
});

test("shouldShowBlockedSubmitNotice auto-dismisses when idle, paused, empty, or prefixed with /btw", () => {
  assert.equal(
    shouldShowBlockedSubmitNotice({ blocked: true, running: true, value: "继续检查接口", isBtw: false }),
    true,
  );
  // Not blocked yet
  assert.equal(
    shouldShowBlockedSubmitNotice({ blocked: false, running: true, value: "继续检查接口", isBtw: false }),
    false,
  );
  // Run finished or worker paused
  assert.equal(
    shouldShowBlockedSubmitNotice({ blocked: true, running: false, value: "继续检查接口", isBtw: false }),
    false,
  );
  // Input cleared
  assert.equal(shouldShowBlockedSubmitNotice({ blocked: true, running: true, value: "  ", isBtw: false }), false);
  // User added /btw prefix
  assert.equal(
    shouldShowBlockedSubmitNotice({
      blocked: true,
      running: true,
      value: "/btw 继续检查接口",
      isBtw: isBtw("/btw 继续检查接口"),
    }),
    false,
  );
});

test("evaluatePendingWorkerSend sends only when the same worker enters paused state", () => {
  const pending = {
    taskId: "task-1",
    sessionId: "42",
    intentId: "42",
    message: "改测 /api/v2",
    requestId: "req-1",
  };

  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "42",
      intentId: "42",
      status: "running",
      inherited: false,
    }),
    "wait",
  );

  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "42",
      intentId: "42",
      status: "paused",
      inherited: false,
    }),
    "send",
  );

  // Switching to another session cancels pending send
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "main:0",
      intentId: undefined,
      status: "running",
      inherited: false,
    }),
    "cancel",
  );

  // Switching to another worker cancels pending send
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "43",
      intentId: "43",
      status: "paused",
      inherited: false,
    }),
    "cancel",
  );

  // Switching tasks cancels pending send
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-2",
      sessionId: "42",
      intentId: "42",
      status: "paused",
      inherited: false,
    }),
    "cancel",
  );

  // Worker finishing or failing instead of pausing cancels pending send
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "42",
      intentId: "42",
      status: "done",
      inherited: false,
    }),
    "cancel",
  );

  // Inherited worker is read-only and cancels pending send
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-1",
      sessionId: "42",
      intentId: "42",
      status: "paused",
      inherited: true,
    }),
    "cancel",
  );

  assert.equal(
    evaluatePendingWorkerSend(null, {
      taskId: "task-1",
      sessionId: "42",
      intentId: "42",
      status: "paused",
    }),
    "cancel",
  );
});
