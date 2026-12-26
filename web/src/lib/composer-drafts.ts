import type { ChatAttachment } from "./types";

export interface ComposerDraft {
  readonly input: string;
  readonly attachments: readonly ChatAttachment[];
  readonly uploadingCount: number;
  readonly sendingCount: number;
  readonly requestId: string;
}

export const EMPTY_COMPOSER_DRAFT: ComposerDraft = Object.freeze({
  input: "",
  attachments: Object.freeze([]),
  uploadingCount: 0,
  sendingCount: 0,
  requestId: "",
});

export function taskMainDraftKey(taskId: string, sessionKey: string): string {
  return `task:${taskId}:${sessionKey}`;
}

export function taskWorkerDraftKey(taskId: string, intentId: string): string {
  return `task:${taskId}:intent:${intentId}`;
}

export function conversationDraftKey(convId: number): string {
  return `conv:${convId}`;
}

function isEmptyDraft(draft: ComposerDraft): boolean {
  return (
    draft.input === "" &&
    draft.attachments.length === 0 &&
    draft.uploadingCount === 0 &&
    draft.sendingCount === 0 &&
    draft.requestId === ""
  );
}

function mergeAttachments(
  existing: readonly ChatAttachment[],
  incoming: readonly ChatAttachment[],
): readonly ChatAttachment[] {
  if (incoming.length === 0) return existing;
  if (existing.length === 0) return [...incoming];
  const seen = new Set(existing.map((a) => a.path));
  const merged = [...existing];
  for (const item of incoming) {
    if (!seen.has(item.path)) {
      seen.add(item.path);
      merged.push(item);
    }
  }
  return merged;
}

export interface ComposerDraftStore {
  get(key: string): ComposerDraft;
  subscribe(key: string, listener: () => void): () => void;
  setInput(key: string, input: string, opts?: { resetRequestId?: boolean }): void;
  setDraft(key: string, patch: { input?: string; attachments?: readonly ChatAttachment[] }): void;
  appendAttachments(key: string, attachments: readonly ChatAttachment[]): void;
  removeAttachment(key: string, path: string): void;
  clearContent(key: string): void;
  clearAll(key: string): void;
  beginUpload(key: string): void;
  endUpload(key: string): void;
  beginSend(key: string, requestId?: string): void;
  endSend(key: string): void;
  restoreFailedSend(key: string, input: string, attachments: readonly ChatAttachment[]): void;
  resetForTest(): void;
}

export function createComposerDraftStore(): ComposerDraftStore {
  const drafts = new Map<string, ComposerDraft>();
  const listenersByKey = new Map<string, Set<() => void>>();

  function get(key: string): ComposerDraft {
    return drafts.get(key) ?? EMPTY_COMPOSER_DRAFT;
  }

  function emit(key: string): void {
    const listeners = listenersByKey.get(key);
    if (!listeners || listeners.size === 0) return;
    for (const listener of [...listeners]) {
      listener();
    }
  }

  function update(key: string, updater: (prev: ComposerDraft) => ComposerDraft): void {
    const prev = get(key);
    const next = updater(prev);
    if (
      next.input === prev.input &&
      next.attachments === prev.attachments &&
      next.uploadingCount === prev.uploadingCount &&
      next.sendingCount === prev.sendingCount &&
      next.requestId === prev.requestId
    ) {
      return;
    }
    if (isEmptyDraft(next)) {
      drafts.delete(key);
    } else {
      drafts.set(key, next);
    }
    emit(key);
  }

  return {
    get,

    subscribe(key: string, listener: () => void): () => void {
      let set = listenersByKey.get(key);
      if (!set) {
        set = new Set();
        listenersByKey.set(key, set);
      }
      set.add(listener);
      return () => {
        set.delete(listener);
        if (set.size === 0) {
          listenersByKey.delete(key);
        }
      };
    },

    setInput(key: string, input: string, opts?: { resetRequestId?: boolean }): void {
      update(key, (prev) => ({
        ...prev,
        input,
        requestId: opts?.resetRequestId ? "" : prev.requestId,
      }));
    },

    setDraft(key: string, patch: { input?: string; attachments?: readonly ChatAttachment[] }): void {
      update(key, (prev) => ({
        ...prev,
        input: patch.input ?? prev.input,
        attachments: patch.attachments ? [...patch.attachments] : prev.attachments,
      }));
    },

    appendAttachments(key: string, attachments: readonly ChatAttachment[]): void {
      if (attachments.length === 0) return;
      update(key, (prev) => ({
        ...prev,
        attachments: mergeAttachments(prev.attachments, attachments),
      }));
    },

    removeAttachment(key: string, path: string): void {
      update(key, (prev) => {
        const nextAttachments = prev.attachments.filter((x) => x.path !== path);
        if (nextAttachments.length === prev.attachments.length) return prev;
        return { ...prev, attachments: nextAttachments };
      });
    },

    clearContent(key: string): void {
      update(key, (prev) => ({
        ...prev,
        input: "",
        attachments: EMPTY_COMPOSER_DRAFT.attachments,
        requestId: "",
      }));
    },

    clearAll(key: string): void {
      if (!drafts.has(key)) return;
      drafts.delete(key);
      emit(key);
    },

    beginUpload(key: string): void {
      update(key, (prev) => ({
        ...prev,
        uploadingCount: prev.uploadingCount + 1,
      }));
    },

    endUpload(key: string): void {
      update(key, (prev) => ({
        ...prev,
        uploadingCount: Math.max(0, prev.uploadingCount - 1),
      }));
    },

    beginSend(key: string, requestId?: string): void {
      update(key, (prev) => ({
        ...prev,
        sendingCount: prev.sendingCount + 1,
        requestId: requestId ?? prev.requestId,
      }));
    },

    endSend(key: string): void {
      update(key, (prev) => ({
        ...prev,
        sendingCount: Math.max(0, prev.sendingCount - 1),
      }));
    },

    restoreFailedSend(key: string, input: string, attachments: readonly ChatAttachment[]): void {
      update(key, (prev) => ({
        ...prev,
        // Preserve anything newly typed into this draft while the failed send was in flight.
        input: prev.input ? prev.input : input,
        attachments: mergeAttachments(attachments, prev.attachments),
      }));
    },

    resetForTest(): void {
      const keys = [...new Set([...drafts.keys(), ...listenersByKey.keys()])];
      drafts.clear();
      for (const key of keys) emit(key);
    },
  };
}

export const composerDraftStore = createComposerDraftStore();

/**
 * Runs an attachment upload bound to a specific draft key so that completing
 * after the composer unmounts still appends the uploaded attachments and clears
 * the uploading indicator on the original task/session draft.
 */
export async function uploadDraftAttachments(
  store: ComposerDraftStore,
  key: string,
  uploader: () => Promise<readonly ChatAttachment[]>,
): Promise<readonly ChatAttachment[]> {
  store.beginUpload(key);
  try {
    const uploaded = await uploader();
    store.appendAttachments(key, uploaded);
    return uploaded;
  } finally {
    store.endUpload(key);
  }
}

/**
 * Clears draft content eagerly before sending and restores it to the original
 * draft key if sending fails — even if the composer unmounted while in flight.
 */
export async function submitDraftWithRestore(
  store: ComposerDraftStore,
  key: string,
  text: string,
  attachments: readonly ChatAttachment[],
  onSend: (text: string, attachments: ChatAttachment[]) => Promise<boolean>,
): Promise<boolean> {
  const snapshotAttachments = [...attachments];
  store.clearContent(key);
  const ok = await onSend(text, snapshotAttachments);
  if (!ok) {
    store.restoreFailedSend(key, text, snapshotAttachments);
  }
  return ok;
}

/**
 * Sends a worker guidance message bound to its draft key so completion after
 * unmount clears the draft on success and retains text + idempotency requestId
 * on failure while clearing the in-flight sending indicator.
 */
export async function submitWorkerDraft<T>(
  store: ComposerDraftStore,
  key: string,
  requestId: string,
  sendFn: (requestId: string) => Promise<T>,
): Promise<T> {
  store.beginSend(key, requestId);
  try {
    const result = await sendFn(requestId);
    store.clearContent(key);
    return result;
  } finally {
    store.endSend(key);
  }
}
