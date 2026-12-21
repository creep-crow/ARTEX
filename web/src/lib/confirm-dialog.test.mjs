import { createConfirmController } from "./confirm-dialog.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("resolves false when cancelled while idle and never invokes onConfirm", async () => {
  const controller = createConfirmController();
  let invoked = 0;

  const promise = controller.request({
    title: "删除配置？",
    variant: "destructive",
    onConfirm: () => {
      invoked += 1;
    },
  });

  assert.equal(controller.getState().open, true);
  assert.equal(controller.getState().pending, false);

  controller.cancel();

  assert.equal(await promise, false);
  assert.equal(invoked, 0);
  assert.equal(controller.getState().open, false);
});

test("resolves true immediately when no onConfirm callback is supplied", async () => {
  const controller = createConfirmController();
  const promise = controller.request({
    title: "确认更新？",
    confirmLabel: "确认更新",
  });

  await controller.confirm();

  assert.equal(await promise, true);
  assert.equal(controller.getState().open, false);
  assert.equal(controller.getState().pending, false);
});

test("keeps dialog pending during async onConfirm, blocks cancel and duplicate confirms", async () => {
  const controller = createConfirmController();
  let calls = 0;
  let releaseAction;
  const actionDone = new Promise((resolve) => {
    releaseAction = resolve;
  });

  const promise = controller.request({
    title: "删除 MCP 服务器？",
    variant: "destructive",
    onConfirm: async () => {
      calls += 1;
      await actionDone;
    },
  });

  const firstConfirm = controller.confirm();
  assert.equal(controller.getState().open, true);
  assert.equal(controller.getState().pending, true);

  // Duplicate confirm and cancel attempts while pending must be ignored.
  await controller.confirm();
  controller.cancel();
  assert.equal(calls, 1);
  assert.equal(controller.getState().open, true);
  assert.equal(controller.getState().pending, true);

  releaseAction();
  await firstConfirm;

  assert.equal(await promise, true);
  assert.equal(calls, 1);
  assert.equal(controller.getState().open, false);
  assert.equal(controller.getState().pending, false);
});

test("closes dialog and propagates error if async onConfirm rejects", async () => {
  const controller = createConfirmController();
  const promise = controller.request({
    title: "删除工具？",
    variant: "destructive",
    onConfirm: async () => {
      throw new Error("delete failed");
    },
  });

  await controller.confirm();

  await assert.rejects(promise, /delete failed/);
  assert.equal(controller.getState().open, false);
  assert.equal(controller.getState().pending, false);
});

test("rejects overlapping request with false while a dialog is already open", async () => {
  const controller = createConfirmController();
  const first = controller.request({ title: "First" });
  const second = controller.request({ title: "Second" });

  assert.equal(await second, false);
  assert.equal(controller.getState().options?.title, "First");

  controller.cancel();
  assert.equal(await first, false);
});

test("dispose resolves any open dialog as false", async () => {
  const controller = createConfirmController();
  const pending = controller.request({ title: "Pending" });

  controller.dispose();
  assert.equal(await pending, false);
  assert.equal(controller.getState().open, false);
});
