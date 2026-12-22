import type { TaskArchiveState } from "./types";

const RESTORE_IN_PROGRESS_STATES = new Set<TaskArchiveState>(["restore_queued", "restoring"]);

export interface PendingRestoreReconcileResult {
  removedIDs: number[];
  restored: boolean;
}

/**
 * Reconciles pending archive restore IDs against `Promise.allSettled` results from `api.taskArchive(id)`.
 *
 * - Fulfilled responses still in `restore_queued` or `restoring` remain pending.
 * - Fulfilled responses in any other state (such as `restore_failed`) are removed without marking restored.
 * - Rejected responses containing `"归档不存在"` mean restoration succeeded and the archive row was removed;
 *   those IDs are removed and `restored` is set to `true`.
 * - Other transient rejections keep the ID pending for the next poll.
 */
export function reconcilePendingRestoreIDs(
  pendingIDs: readonly number[],
  results: readonly PromiseSettledResult<{ state: TaskArchiveState }>[],
): PendingRestoreReconcileResult {
  const removedIDs: number[] = [];
  let restored = false;

  pendingIDs.forEach((id, index) => {
    const result = results[index];
    if (!result) return;
    if (result.status === "fulfilled") {
      if (!RESTORE_IN_PROGRESS_STATES.has(result.value.state)) {
        removedIDs.push(id);
      }
      return;
    }
    if (result.reason instanceof Error && result.reason.message.includes("归档不存在")) {
      removedIDs.push(id);
      restored = true;
    }
  });

  return { removedIDs, restored };
}
