import {
  conversationDraftKey,
  createComposerDraftStore,
  EMPTY_COMPOSER_DRAFT,
  submitDraftWithRestore,
  submitWorkerDraft,
  taskMainDraftKey,
  taskWorkerDraftKey,
  uploadDraftAttachments,
} from "./composer-drafts.ts";
import {
  evaluatePendingWorkerSend,
  shouldShowBlockedSubmitNotice,
  shouldTriggerBlockedSubmit,
} from "./composer-feedback.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(__dirname, "..");

// Minimal synchronous React hook harness supporting useCallback + useSyncExternalStore
// so we can mount, unmount, and remount real useComposerDraft consumers under node:test.
function createHookHarness() {
  let activeInstance = null;

  const reactShim = {
    useCallback(fn, deps) {
      const inst = activeInstance;
      const idx = inst.hookIndex++;
      const prev = inst.hooks[idx];
      if (!prev || !depsEqual(prev.deps, deps)) {
        inst.hooks[idx] = { fn, deps };
      }
      return inst.hooks[idx].fn;
    },
    useSyncExternalStore(subscribe, getSnapshot) {
      const inst = activeInstance;
      const idx = inst.hookIndex++;
      const prev = inst.hooks[idx];
      if (!prev || prev.subscribe !== subscribe) {
        if (prev?.unsubscribe) prev.unsubscribe();
        const unsubscribe = subscribe(() => {
          if (!inst.unmounted) inst.render();
        });
        inst.hooks[idx] = { subscribe, unsubscribe };
      }
      return getSnapshot();
    },
  };

  function depsEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!Object.is(a[i], b[i])) return false;
    }
    return true;
  }

  function mount(renderFn) {
    const inst = {
      hooks: [],
      hookIndex: 0,
      unmounted: false,
      renderCount: 0,
      current: undefined,
      render() {
        if (inst.unmounted) return inst.current;
        const prev = activeInstance;
        activeInstance = inst;
        inst.hookIndex = 0;
        try {
          inst.renderCount++;
          inst.current = renderFn();
        } finally {
          activeInstance = prev;
        }
        return inst.current;
      },
      unmount() {
        inst.unmounted = true;
        for (const hook of inst.hooks) {
          if (hook?.unsubscribe) hook.unsubscribe();
        }
        inst.hooks = [];
      },
    };
    inst.render();
    return inst;
  }

  return { reactShim, mount };
}

const harness = createHookHarness();
globalThis.__ARTEX_COMPOSER_REACT_SHIM__ = harness.reactShim;
const reactShimUrl =
  "data:text/javascript,export default globalThis.__ARTEX_COMPOSER_REACT_SHIM__;export const useCallback = globalThis.__ARTEX_COMPOSER_REACT_SHIM__.useCallback;export const useSyncExternalStore = globalThis.__ARTEX_COMPOSER_REACT_SHIM__.useSyncExternalStore;";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "react") {
      return { url: reactShimUrl, shortCircuit: true };
    }
    if (specifier.startsWith("@/")) {
      const target = path.join(srcRoot, `${specifier.slice(2)}.ts`);
      return { url: pathToFileURL(target).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const { useComposerDraft } = await import("../hooks/use-composer-draft.ts");

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const fileA = { name: "scan.log", path: "uploads/scan.log", size: 1280 };
const fileB = { name: "poc.txt", path: "uploads/poc.txt", size: 512 };

test("switch-away-and-back regression: main session draft text and attachments survive switching to a worker and back", () => {
  const store = createComposerDraftStore();
  const mainKey = taskMainDraftKey("task-42", "main:0");
  const workerKey = taskWorkerDraftKey("task-42", "intent-7");

  // 1. Mount MainAgentComposer on main:0, type text, and attach a file.
  const mainMount1 = harness.mount(() => useComposerDraft(mainKey, store));
  assert.equal(mainMount1.current, EMPTY_COMPOSER_DRAFT);

  store.setInput(mainKey, "检查 8080 端口的 SSRF");
  store.appendAttachments(mainKey, [fileA]);
  assert.equal(mainMount1.current.input, "检查 8080 端口的 SSRF");
  assert.deepEqual(mainMount1.current.attachments, [fileA]);

  // 2. Switch to a worker session -> MainAgentComposer unmounts, WorkerComposer mounts.
  mainMount1.unmount();
  const workerMount = harness.mount(() => useComposerDraft(workerKey, store));
  assert.equal(workerMount.current.input, "");
  store.setInput(workerKey, "优先验证 /internal/health", { resetRequestId: true });
  assert.equal(workerMount.current.input, "优先验证 /internal/health");

  // 3. Switch back to the same main session -> WorkerComposer unmounts, MainAgentComposer remounts.
  workerMount.unmount();
  const mainMount2 = harness.mount(() => useComposerDraft(mainKey, store));
  assert.equal(mainMount2.current.input, "检查 8080 端口的 SSRF");
  assert.deepEqual(mainMount2.current.attachments, [fileA]);

  // 4. Switch back to the worker -> worker draft is also retained.
  mainMount2.unmount();
  const workerMount2 = harness.mount(() => useComposerDraft(workerKey, store));
  assert.equal(workerMount2.current.input, "优先验证 /internal/health");
  workerMount2.unmount();
});

test("drafts are isolated per task, main segment, and conversation without notifying unrelated subscribers", () => {
  const store = createComposerDraftStore();
  const task1Main0 = taskMainDraftKey("task-1", "main:0");
  const task1Main1 = taskMainDraftKey("task-1", "main:1");
  const task2Main0 = taskMainDraftKey("task-2", "main:0");
  const conv1 = conversationDraftKey(101);
  const conv2 = conversationDraftKey(202);

  const sub1 = harness.mount(() => useComposerDraft(task1Main0, store));
  const sub2 = harness.mount(() => useComposerDraft(task2Main0, store));
  const subConv1 = harness.mount(() => useComposerDraft(conv1, store));

  const rendersBefore = { sub1: sub1.renderCount, sub2: sub2.renderCount, subConv1: subConv1.renderCount };

  store.setInput(task1Main0, "Task 1 seg 0 draft");
  store.setInput(task1Main1, "Task 1 seg 1 draft");
  store.setInput(conv2, "Conversation 2 draft");

  assert.equal(sub1.renderCount, rendersBefore.sub1 + 1);
  assert.equal(sub2.renderCount, rendersBefore.sub2);
  assert.equal(subConv1.renderCount, rendersBefore.subConv1);

  assert.equal(store.get(task1Main0).input, "Task 1 seg 0 draft");
  assert.equal(store.get(task1Main1).input, "Task 1 seg 1 draft");
  assert.equal(store.get(task2Main0).input, "");
  assert.equal(store.get(conv1).input, "");
  assert.equal(store.get(conv2).input, "Conversation 2 draft");

  sub1.unmount();
  sub2.unmount();
  subConv1.unmount();
});

test("pending upload resolving after composer unmount lands in the original task/session draft", async () => {
  const store = createComposerDraftStore();
  const mainKey = taskMainDraftKey("task-42", "main:0");
  const upload1 = deferred();
  const upload2 = deferred();

  const mainMount1 = harness.mount(() => useComposerDraft(mainKey, store));
  store.setInput(mainKey, "附上两个日志");

  // Start two overlapping uploads, then immediately switch away (unmount).
  const p1 = uploadDraftAttachments(store, mainKey, () => upload1.promise);
  const p2 = uploadDraftAttachments(store, mainKey, () => upload2.promise);
  assert.equal(mainMount1.current.uploadingCount, 2);

  mainMount1.unmount();

  // First upload resolves while unmounted; uploadingCount stays 1 until second finishes.
  upload1.resolve([fileA]);
  await p1;
  assert.equal(store.get(mainKey).uploadingCount, 1);
  assert.deepEqual(store.get(mainKey).attachments, [fileA]);

  // Second upload fails while unmounted; uploadingCount drops to 0 and fileA remains.
  upload2.reject(new Error("network timeout"));
  await assert.rejects(p2, /network timeout/);
  assert.equal(store.get(mainKey).uploadingCount, 0);
  assert.deepEqual(store.get(mainKey).attachments, [fileA]);

  // Return to the main session -> draft text, uploaded file, and cleared spinner are visible.
  const mainMount2 = harness.mount(() => useComposerDraft(mainKey, store));
  assert.equal(mainMount2.current.input, "附上两个日志");
  assert.deepEqual(mainMount2.current.attachments, [fileA]);
  assert.equal(mainMount2.current.uploadingCount, 0);
  mainMount2.unmount();
});

test("failed send resolving after composer unmount restores text and attachments to the original session draft", async () => {
  const store = createComposerDraftStore();
  const mainKey = taskMainDraftKey("task-42", "main:0");
  const sendDeferred = deferred();

  const mainMount1 = harness.mount(() => useComposerDraft(mainKey, store));
  store.setInput(mainKey, "重跑 SQLi 检测");
  store.appendAttachments(mainKey, [fileA, fileB]);

  const sendPromise = submitDraftWithRestore(
    store,
    mainKey,
    mainMount1.current.input,
    mainMount1.current.attachments,
    () => sendDeferred.promise,
  );

  // Composer clears eagerly on submit.
  assert.equal(mainMount1.current.input, "");
  assert.deepEqual(mainMount1.current.attachments, []);

  // User switches away to a worker before the send request finishes.
  mainMount1.unmount();

  // Request fails while unmounted -> text and attachments are restored on mainKey.
  sendDeferred.resolve(false);
  const ok = await sendPromise;
  assert.equal(ok, false);

  // User returns to the main session -> both text and attachments are restored.
  const mainMount2 = harness.mount(() => useComposerDraft(mainKey, store));
  assert.equal(mainMount2.current.input, "重跑 SQLi 检测");
  assert.deepEqual(mainMount2.current.attachments, [fileA, fileB]);
  mainMount2.unmount();
});

test("successful send resolving after unmount keeps the draft cleared", async () => {
  const store = createComposerDraftStore();
  const mainKey = taskMainDraftKey("task-42", "main:0");
  const sendDeferred = deferred();

  store.setDraft(mainKey, { input: "继续扫描", attachments: [fileA] });
  const sendPromise = submitDraftWithRestore(store, mainKey, "继续扫描", [fileA], () => sendDeferred.promise);
  assert.equal(store.get(mainKey), EMPTY_COMPOSER_DRAFT);

  sendDeferred.resolve(true);
  assert.equal(await sendPromise, true);
  assert.equal(store.get(mainKey), EMPTY_COMPOSER_DRAFT);
});

test("worker draft send retains text and idempotency requestId on failure and clears on success across unmount", async () => {
  const store = createComposerDraftStore();
  const workerKey = taskWorkerDraftKey("task-42", "intent-9");

  const workerMount1 = harness.mount(() => useComposerDraft(workerKey, store));
  store.setInput(workerKey, "改用 POST 重试", { resetRequestId: true });

  // First attempt fails after unmount -> text & requestId are retained, sendingCount returns to 0.
  const failDeferred = deferred();
  const pFail = submitWorkerDraft(store, workerKey, "req-1", () => failDeferred.promise);
  assert.equal(workerMount1.current.sendingCount, 1);
  assert.equal(workerMount1.current.requestId, "req-1");
  workerMount1.unmount();

  failDeferred.reject(new Error("503"));
  await assert.rejects(pFail, /503/);

  const workerMount2 = harness.mount(() => useComposerDraft(workerKey, store));
  assert.equal(workerMount2.current.sendingCount, 0);
  assert.equal(workerMount2.current.input, "改用 POST 重试");
  assert.equal(workerMount2.current.requestId, "req-1");

  // Retry succeeds after unmount -> draft & requestId are cleared.
  const okDeferred = deferred();
  const pOk = submitWorkerDraft(store, workerKey, workerMount2.current.requestId, () => okDeferred.promise);
  workerMount2.unmount();

  okDeferred.resolve({ state: "running" });
  assert.deepEqual(await pOk, { state: "running" });
  assert.equal(store.get(workerKey), EMPTY_COMPOSER_DRAFT);
});

test("reconciled #116 + #118 flow: blocked submit, pause-and-send cancellation on switch, and draft preservation work together", async () => {
  const store = createComposerDraftStore();
  const workerKey = taskWorkerDraftKey("task-42", "intent-7");
  const mainKey = taskMainDraftKey("task-42", "main:0");

  // 1. User types a steering draft while Worker #7 is running and triggers a blocked submit.
  const workerMount1 = harness.mount(() => useComposerDraft(workerKey, store));
  store.setInput(workerKey, "改测 /api/v2/admin", { resetRequestId: true });
  assert.equal(
    shouldTriggerBlockedSubmit({ running: true, value: workerMount1.current.input, isBtw: false, sending: false }),
    true,
  );
  assert.equal(
    shouldShowBlockedSubmitNotice({ blocked: true, running: true, value: workerMount1.current.input, isBtw: false }),
    true,
  );

  // 2. User triggers pause-and-send, then switches away to main before pause finishes.
  const pending = {
    taskId: "task-42",
    sessionId: "intent-7",
    intentId: "intent-7",
    message: workerMount1.current.input,
    requestId: "req-pause-1",
  };
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-42",
      sessionId: "s-main-0",
      intentId: undefined,
      status: "running",
      inherited: false,
    }),
    "cancel",
  );
  workerMount1.unmount();

  // Main composer mounts with its own isolated draft.
  const mainMount = harness.mount(() => useComposerDraft(mainKey, store));
  assert.equal(mainMount.current.input, "");
  mainMount.unmount();

  // 3. Returning to Worker #7 retains the typed draft; once paused, pause-and-send delivers it.
  const workerMount2 = harness.mount(() => useComposerDraft(workerKey, store));
  assert.equal(workerMount2.current.input, "改测 /api/v2/admin");
  assert.equal(
    evaluatePendingWorkerSend(pending, {
      taskId: "task-42",
      sessionId: "intent-7",
      intentId: "intent-7",
      status: "paused",
      inherited: false,
    }),
    "send",
  );

  const sendDeferred = deferred();
  const pSend = submitWorkerDraft(store, workerKey, pending.requestId, () => sendDeferred.promise);
  assert.equal(workerMount2.current.sendingCount, 1);
  assert.equal(workerMount2.current.requestId, "req-pause-1");

  sendDeferred.resolve({ state: "running" });
  assert.deepEqual(await pSend, { state: "running" });
  assert.equal(store.get(workerKey), EMPTY_COMPOSER_DRAFT);
  workerMount2.unmount();
});

test("source guardrails: composers subscribe to external draft store and retain blocked-submit feedback", () => {
  const sessionsTabSrc = readFileSync(
    new URL("../app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx", import.meta.url),
    "utf8",
  );
  const chatPageSrc = readFileSync(new URL("../app/(main)/chat/page.tsx", import.meta.url), "utf8");

  // External draft store wiring in SessionsTab and ChatPage
  assert.match(sessionsTabSrc, /const draftKey = taskMainDraftKey\(taskId, sessionKey\);/);
  assert.match(sessionsTabSrc, /const draftKey = taskWorkerDraftKey\(taskId, intentId\);/);
  assert.match(sessionsTabSrc, /uploadDraftAttachments\(composerDraftStore, draftKey/);
  assert.match(sessionsTabSrc, /submitDraftWithRestore\(composerDraftStore, draftKey/);
  assert.match(sessionsTabSrc, /submitWorkerDraft\(composerDraftStore, draftKey/);
  assert.match(chatPageSrc, /const draftKey = conversationDraftKey\(convId\);/);
  assert.match(chatPageSrc, /uploadDraftAttachments\(composerDraftStore, draftKey/);
  assert.match(chatPageSrc, /submitDraftWithRestore\(composerDraftStore, draftKey/);

  // Reconciled #116 inline blocked-submit feedback, /btw conversion, and worker pause-and-send
  assert.match(chatPageSrc, /<ComposerBlockedNotice/);
  assert.match(chatPageSrc, /shouldTriggerBlockedSubmit\(/);
  assert.match(chatPageSrc, /shouldShowBlockedSubmitNotice\(/);
  assert.match(chatPageSrc, /onAskBtw=\{askAsBtw\}/);

  assert.match(sessionsTabSrc, /<ComposerBlockedNotice/);
  assert.match(sessionsTabSrc, /shouldTriggerBlockedSubmit\(/);
  assert.match(sessionsTabSrc, /shouldShowBlockedSubmitNotice\(/);
  assert.match(sessionsTabSrc, /evaluatePendingWorkerSend\(/);
  assert.match(sessionsTabSrc, /async function pauseAndSendWorkerChat\(\)/);
  assert.match(sessionsTabSrc, /onPauseAndSend=\{\(\) => void pauseAndSendWorkerChat\(\)\}/);
  assert.match(sessionsTabSrc, /onAskBtw=\{askMainAsBtw\}/);
  assert.match(sessionsTabSrc, /onAskBtw=\{askWorkerAsBtw\}/);
  assert.match(sessionsTabSrc, /正在运行，需先暂停再调整方向，或输入 \/btw 提问…/);

  // Existing validation & error toasts preserved
  assert.match(sessionsTabSrc, /toast\.error\(`消息不能超过 \$\{MAX_WORKER_MESSAGE_CHARS\} 个字符`\)/);
  assert.match(sessionsTabSrc, /aria-invalid=\{workerMessageCharCount\(workerMessage\) > MAX_WORKER_MESSAGE_CHARS\}/);
  assert.match(sessionsTabSrc, /toast\.error\(`上传失败：\$\{\(e as Error\)\.message\}`\)/);
  assert.match(sessionsTabSrc, /toast\.error\(`发送失败：\$\{\(e as Error\)\.message \|\| "请稍后重试"\}`\)/);
});
