import { createConfirmController } from "./confirm-dialog.ts";
import { createUnsavedCloseGuard, DEFAULT_UNSAVED_CLOSE_CONFIRM } from "./unsaved-close-guard.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("closes immediately without prompting when clean", async () => {
  const confirm = createConfirmController();
  let closed = 0;
  let confirmCalls = 0;

  const guard = createUnsavedCloseGuard({
    isDirty: () => false,
    confirm: (opts) => {
      confirmCalls += 1;
      return confirm.request(opts);
    },
    onClose: () => {
      closed += 1;
    },
  });

  const result = await guard.requestClose();
  assert.equal(result, true);
  assert.equal(closed, 1);
  assert.equal(confirmCalls, 0);
  assert.equal(confirm.getState().open, false);
});

test("keeps drawer open when dirty close is cancelled", async () => {
  const confirm = createConfirmController();
  let closed = 0;

  const guard = createUnsavedCloseGuard({
    isDirty: () => true,
    confirm: (opts) => confirm.request(opts),
    onClose: () => {
      closed += 1;
    },
  });

  const pending = guard.requestClose();
  assert.equal(guard.isConfirming(), true);
  assert.equal(confirm.getState().open, true);
  assert.equal(confirm.getState().options?.variant, "destructive");
  assert.equal(confirm.getState().options?.title, DEFAULT_UNSAVED_CLOSE_CONFIRM.title);
  assert.equal(confirm.getState().options?.confirmLabel, DEFAULT_UNSAVED_CLOSE_CONFIRM.confirmLabel);
  assert.equal(confirm.getState().options?.cancelLabel, DEFAULT_UNSAVED_CLOSE_CONFIRM.cancelLabel);

  confirm.cancel();
  assert.equal(await pending, false);
  assert.equal(closed, 0);
  assert.equal(guard.isConfirming(), false);
});

test("closes and runs cleanup when dirty close is confirmed", async () => {
  const confirm = createConfirmController();
  let cleaned = 0;

  const guard = createUnsavedCloseGuard({
    isDirty: () => true,
    confirm: (opts) => confirm.request(opts),
    onClose: () => {
      cleaned += 1;
    },
  });

  const pending = guard.requestClose();
  assert.equal(confirm.getState().open, true);

  await confirm.confirm();
  assert.equal(await pending, true);
  assert.equal(cleaned, 1);
  assert.equal(guard.isConfirming(), false);
});

test("suppresses duplicate confirmation dialogs on repeated close requests", async () => {
  const confirm = createConfirmController();
  let confirmCalls = 0;
  let closed = 0;

  const guard = createUnsavedCloseGuard({
    isDirty: () => true,
    confirm: (opts) => {
      confirmCalls += 1;
      return confirm.request(opts);
    },
    onClose: () => {
      closed += 1;
    },
  });

  const first = guard.requestClose();
  const second = guard.requestClose();
  guard.handleOpenChange(false);

  assert.equal(await second, false);
  assert.equal(confirmCalls, 1);
  assert.equal(closed, 0);

  confirm.cancel();
  assert.equal(await first, false);
  assert.equal(closed, 0);
});

test("handleOpenChange(true) calls onOpen without prompting and closeImmediately bypasses dirty check", () => {
  const confirm = createConfirmController();
  let opened = 0;
  let closed = 0;
  let confirmCalls = 0;

  const guard = createUnsavedCloseGuard({
    isDirty: () => true,
    confirm: (opts) => {
      confirmCalls += 1;
      return confirm.request(opts);
    },
    onOpen: () => {
      opened += 1;
    },
    onClose: () => {
      closed += 1;
    },
  });

  guard.handleOpenChange(true);
  assert.equal(opened, 1);
  assert.equal(confirmCalls, 0);

  guard.closeImmediately();
  assert.equal(closed, 1);
  assert.equal(confirmCalls, 0);
});
