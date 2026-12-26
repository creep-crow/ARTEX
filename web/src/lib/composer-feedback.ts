export interface BlockedSubmitCheck {
  running: boolean;
  value: string;
  isBtw: boolean;
  sending?: boolean;
}

export interface BlockedNoticeCheck {
  blocked: boolean;
  running: boolean;
  value: string;
  isBtw: boolean;
}

export interface PendingWorkerSend {
  taskId: string;
  sessionId: string;
  intentId: string;
  message: string;
  requestId: string;
}

export interface PendingWorkerContext {
  taskId: string;
  sessionId: string;
  intentId?: string;
  status?: string;
  inherited?: boolean;
}

export type PendingWorkerSendDecision = "wait" | "send" | "cancel";

/**
 * Returns true when a submit shortcut press should display inline blocked feedback
 * instead of silently dropping the user's draft while a run is active.
 */
export function shouldTriggerBlockedSubmit({ running, value, isBtw, sending = false }: BlockedSubmitCheck): boolean {
  return running && !sending && value.trim().length > 0 && !isBtw;
}

/**
 * Returns true while the inline blocked-submission notice should remain visible.
 * Automatically clears when the run finishes, the worker pauses (`running` becomes false),
 * the draft is cleared, or the user adds the `/btw` prefix.
 */
export function shouldShowBlockedSubmitNotice({ blocked, running, value, isBtw }: BlockedNoticeCheck): boolean {
  return blocked && running && value.trim().length > 0 && !isBtw;
}

/**
 * Decides whether a pending "pause and send" worker draft should keep waiting,
 * fire immediately now that the worker is paused, or be cancelled because the
 * operator switched tasks/sessions or the worker exited to a non-runnable state.
 */
export function evaluatePendingWorkerSend(
  pending: PendingWorkerSend | null,
  context: PendingWorkerContext,
): PendingWorkerSendDecision {
  if (!pending) return "cancel";
  if (
    context.inherited ||
    pending.taskId !== context.taskId ||
    pending.sessionId !== context.sessionId ||
    pending.intentId !== context.intentId
  ) {
    return "cancel";
  }
  if (context.status === "paused") return "send";
  if (context.status === "running") return "wait";
  return "cancel";
}
