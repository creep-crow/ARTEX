import { createConfirmController } from "./confirm-dialog.ts";
import { createUnsavedCloseGuard } from "./unsaved-close-guard.ts";
import {
  createWorkspaceSaveSnapshot,
  executeWorkspaceSave,
  openWorkspaceEdit,
  updateWorkspaceEditContent,
} from "./workspace-editor.ts";
import assert from "node:assert/strict";
import test from "node:test";

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("edits typed while save is pending remain dirty after save resolves and still prompt on close", async () => {
  const confirm = createConfirmController();
  let state = openWorkspaceEdit({ path: "notes.txt", size: 0, binary: false, content: "" }, 1);
  const setState = (updater) => {
    state = updater(state);
  };

  const guard = createUnsavedCloseGuard({
    isDirty: () => Boolean(state?.dirty),
    confirm: (opts) => confirm.request(opts),
    onClose: () => {
      state = null;
    },
  });

  // Type "A" and start saving it.
  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  assert.equal(state?.dirty, true);

  const deferred = createDeferred();
  const submitted = [];
  const snapshot = createWorkspaceSaveSnapshot(state);
  const savePromise = executeWorkspaceSave({
    snapshot,
    setState,
    writeFile: (path, content) => {
      submitted.push({ path, content });
      return deferred.promise;
    },
  });

  assert.equal(state?.saving, true);
  assert.deepEqual(submitted, [{ path: "notes.txt", content: "A" }]);

  // While save of "A" is pending, user types "B".
  setState((cur) => updateWorkspaceEditContent(cur, "B"));
  assert.equal(state?.content, "B");
  assert.equal(state?.dirty, true);
  assert.equal(state?.saving, true);

  // Resolve the write of "A". Baseline must become "A" (not "B"), and editor stays dirty.
  deferred.resolve();
  assert.equal(await savePromise, true);

  assert.equal(state?.file.content, "A");
  assert.equal(state?.content, "B");
  assert.equal(state?.dirty, true);
  assert.equal(state?.saving, false);

  // Attempting to close must prompt instead of closing silently.
  const closeReq = guard.requestClose();
  assert.equal(confirm.getState().open, true);
  assert.notEqual(state, null);

  confirm.cancel();
  assert.equal(await closeReq, false);
  assert.equal(state?.content, "B");

  // Reverting content back to the saved baseline "A" marks the editor clean and allows immediate close.
  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  assert.equal(state?.dirty, false);
  assert.equal(await guard.requestClose(), true);
  assert.equal(state, null);
});

test("late save completion does not clear dirty state of a different file opened after close", async () => {
  let state = openWorkspaceEdit({ path: "a.txt", size: 0, binary: false, content: "" }, 1);
  const setState = (updater) => {
    state = updater(state);
  };

  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  const deferred = createDeferred();
  const savePromise = executeWorkspaceSave({
    snapshot: createWorkspaceSaveSnapshot(state),
    setState,
    writeFile: () => deferred.promise,
  });

  // Close sheet and open a different file, then edit it.
  state = null;
  state = openWorkspaceEdit({ path: "b.txt", size: 3, binary: false, content: "old" }, 2);
  setState((cur) => updateWorkspaceEditContent(cur, "new"));
  assert.equal(state?.dirty, true);

  // Late save for a.txt resolves.
  deferred.resolve();
  assert.equal(await savePromise, true);

  // b.txt baseline and dirty state must remain intact.
  assert.equal(state?.sessionId, 2);
  assert.equal(state?.file.path, "b.txt");
  assert.equal(state?.file.content, "old");
  assert.equal(state?.content, "new");
  assert.equal(state?.dirty, true);
});

test("late save completion does not clear dirty state when the same file is closed and reopened", async () => {
  let state = openWorkspaceEdit({ path: "a.txt", size: 0, binary: false, content: "" }, 1);
  const setState = (updater) => {
    state = updater(state);
  };

  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  const deferred = createDeferred();
  const savePromise = executeWorkspaceSave({
    snapshot: createWorkspaceSaveSnapshot(state),
    setState,
    writeFile: () => deferred.promise,
  });

  // Close and reopen the same file under a new edit session, then make an unsaved edit.
  state = null;
  state = openWorkspaceEdit({ path: "a.txt", size: 0, binary: false, content: "" }, 2);
  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  assert.equal(state?.dirty, true);

  // Late save from session 1 resolves; session 2 must not be mutated.
  deferred.resolve();
  assert.equal(await savePromise, true);

  assert.equal(state?.sessionId, 2);
  assert.equal(state?.file.content, "");
  assert.equal(state?.content, "A");
  assert.equal(state?.dirty, true);
});

test("late save failure does not clear saving flag of a newer edit session", async () => {
  let state = openWorkspaceEdit({ path: "a.txt", size: 0, binary: false, content: "" }, 1);
  const setState = (updater) => {
    state = updater(state);
  };

  setState((cur) => updateWorkspaceEditContent(cur, "A"));
  const firstDeferred = createDeferred();
  const firstSave = executeWorkspaceSave({
    snapshot: createWorkspaceSaveSnapshot(state),
    setState,
    writeFile: () => firstDeferred.promise,
  });

  // Close, reopen, edit, and start a second save.
  state = null;
  state = openWorkspaceEdit({ path: "a.txt", size: 0, binary: false, content: "" }, 2);
  setState((cur) => updateWorkspaceEditContent(cur, "B"));
  const secondDeferred = createDeferred();
  const secondSave = executeWorkspaceSave({
    snapshot: createWorkspaceSaveSnapshot(state),
    setState,
    writeFile: () => secondDeferred.promise,
  });

  assert.equal(state?.saving, true);

  // First save rejects; second session must stay in saving state.
  firstDeferred.reject(new Error("network error"));
  assert.equal(await firstSave, false);
  assert.equal(state?.sessionId, 2);
  assert.equal(state?.saving, true);
  assert.equal(state?.dirty, true);

  // Second save resolves cleanly.
  secondDeferred.resolve();
  assert.equal(await secondSave, true);
  assert.equal(state?.file.content, "B");
  assert.equal(state?.dirty, false);
  assert.equal(state?.saving, false);
});
