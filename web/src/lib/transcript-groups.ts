import type { Activity } from "./types";

// A tool group pairs a tool_use with its matching tool_result (by tool_use_id);
// a run of consecutive conversational steps (text/thinking/result) from the same
// agent is one "message".
export type Group =
  | { type: "user"; key: number; step: Activity; intent?: boolean }
  | { type: "answer"; key: number; step: Activity }
  | { type: "round"; key: number; label: string }
  | { type: "tool"; key: number; worker: string; use?: Activity; result?: Activity }
  | { type: "msg"; key: number; worker: string; steps: Activity[] }
  | { type: "intercept"; key: number; step: Activity };

export interface TranscriptGroupState {
  readonly steps: readonly Activity[];
  readonly chat: boolean;
  readonly groups: readonly Group[];
  readonly byToolId: ReadonlyMap<string, number>;
  readonly firstWorker: string | undefined;
  readonly hasWorker: boolean;
  readonly showWorker: boolean;
}

function isPureAppend(prevSteps: readonly Activity[], nextSteps: readonly Activity[]): boolean {
  const prevLen = prevSteps.length;
  if (nextSteps.length < prevLen) return false;
  for (let i = 0; i < prevLen; i++) {
    if (nextSteps[i] !== prevSteps[i]) return false;
  }
  return true;
}

function buildFullTranscriptGroups(steps: readonly Activity[], chat: boolean): TranscriptGroupState {
  const groups: Group[] = [];
  const byToolId = new Map<string, number>();
  let hasWorker = false;
  let firstWorker: string | undefined;
  let showWorker = false;

  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (!hasWorker) {
      hasWorker = true;
      firstWorker = s.worker;
    } else if (!showWorker && s.worker !== firstWorker) {
      showWorker = true;
    }

    if (s.kind === "usage") continue; // live token-usage marker — not a rendered step
    if (s.kind === "round") {
      groups.push({ type: "round", key: s.seq, label: s.summary || "新一轮" }); // planner round boundary
      continue;
    }
    if (s.kind === "intercept_request") {
      groups.push({ type: "intercept", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      // human turn OR the LLM-generated intent leading a worker session — both are
      // right-aligned bubbles; `intent` swaps the avatar to a non-human icon.
      groups.push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      continue;
    }
    // In a chat (main agent) the assistant's text/result IS the answer — render it
    // full (markdown), never collapsed. thinking still folds into a compact block.
    if (s.kind === "result" || (chat && s.kind === "text")) {
      groups.push({ type: "answer", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "tool_use") {
      const idx = groups.length;
      if (s.tool_use_id) byToolId.set(s.tool_use_id, idx);
      groups.push({ type: "tool", key: s.seq, worker: s.worker, use: s });
      continue;
    }
    if (s.kind === "tool_result") {
      // bind to its tool_use by id (NOT adjacency — tools can run in parallel)
      const idx = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      const existing = idx !== undefined ? groups[idx] : undefined;
      if (idx !== undefined && existing && existing.type === "tool" && !existing.result) {
        groups[idx] = { ...existing, result: s };
      } else {
        groups.push({ type: "tool", key: s.seq, worker: s.worker, result: s }); // orphan result
      }
      continue;
    }
    const last = groups[groups.length - 1];
    if (last && last.type === "msg" && last.worker === s.worker) {
      last.steps.push(s);
    } else {
      groups.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
    }
  }

  return { steps, chat, groups, byToolId, firstWorker, hasWorker, showWorker };
}

/**
 * Computes transcript groups in a single pass. Equivalent to
 * `updateTranscriptGroups(null, steps, chat).groups`.
 */
export function groupSteps(steps: readonly Activity[], chat: boolean): Group[] {
  return buildFullTranscriptGroups(steps, chat).groups as Group[];
}

/**
 * Incrementally updates grouped transcript rows and `showWorker` state when
 * `nextSteps` is a pure append onto `prev.steps`, reusing unchanged historical
 * `Group` object identities so memoized row components skip re-rendering.
 *
 * Falls back cleanly to a full grouping pass whenever `chat` toggles or the
 * prefix changes (reverse pagination prepends, MAX_KEEP trims, session switches,
 * or out-of-order seq merges).
 */
export function updateTranscriptGroups(
  prev: TranscriptGroupState | null,
  nextSteps: readonly Activity[],
  chat: boolean,
): TranscriptGroupState {
  if (prev !== null && prev.steps === nextSteps && prev.chat === chat) {
    return prev;
  }

  if (prev === null || prev.chat !== chat || prev.steps.length === 0 || !isPureAppend(prev.steps, nextSteps)) {
    return buildFullTranscriptGroups(nextSteps, chat);
  }

  const prevLen = prev.steps.length;
  if (nextSteps.length === prevLen) {
    return { ...prev, steps: nextSteps };
  }

  let groups: Group[] | null = null;
  let byToolId: Map<string, number> | null = null;
  // Tracks whether the trailing `msg` group in `groups` was freshly created or
  // cloned during this append call so we never mutate a previously rendered group.
  let trailingMsgFresh = false;
  let hasWorker = prev.hasWorker;
  let firstWorker = prev.firstWorker;
  let showWorker = prev.showWorker;

  const ensureGroups = (): Group[] => {
    if (groups === null) {
      groups = prev.groups.slice();
    }
    return groups;
  };

  const ensureByToolId = (): Map<string, number> => {
    if (byToolId === null) {
      byToolId = new Map(prev.byToolId);
    }
    return byToolId;
  };

  for (let i = prevLen; i < nextSteps.length; i++) {
    const s = nextSteps[i];
    if (!hasWorker) {
      hasWorker = true;
      firstWorker = s.worker;
    } else if (!showWorker && s.worker !== firstWorker) {
      showWorker = true;
    }

    if (s.kind === "usage") continue;
    if (s.kind === "round") {
      ensureGroups().push({ type: "round", key: s.seq, label: s.summary || "新一轮" });
      trailingMsgFresh = false;
      continue;
    }
    if (s.kind === "intercept_request") {
      ensureGroups().push({ type: "intercept", key: s.seq, step: s });
      trailingMsgFresh = false;
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      ensureGroups().push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      trailingMsgFresh = false;
      continue;
    }
    if (s.kind === "result" || (chat && s.kind === "text")) {
      ensureGroups().push({ type: "answer", key: s.seq, step: s });
      trailingMsgFresh = false;
      continue;
    }
    if (s.kind === "tool_use") {
      const nextGroups = ensureGroups();
      const idx = nextGroups.length;
      if (s.tool_use_id) ensureByToolId().set(s.tool_use_id, idx);
      nextGroups.push({ type: "tool", key: s.seq, worker: s.worker, use: s });
      trailingMsgFresh = false;
      continue;
    }
    if (s.kind === "tool_result") {
      const lookup = byToolId ?? prev.byToolId;
      const idx = s.tool_use_id ? lookup.get(s.tool_use_id) : undefined;
      const source = groups ?? prev.groups;
      const existing = idx !== undefined ? source[idx] : undefined;
      if (idx !== undefined && existing && existing.type === "tool" && !existing.result) {
        ensureGroups()[idx] = { ...existing, result: s };
      } else {
        ensureGroups().push({ type: "tool", key: s.seq, worker: s.worker, result: s });
        trailingMsgFresh = false;
      }
      continue;
    }

    const nextGroups = ensureGroups();
    const lastIdx = nextGroups.length - 1;
    const last = lastIdx >= 0 ? nextGroups[lastIdx] : undefined;
    if (last && last.type === "msg" && last.worker === s.worker) {
      if (trailingMsgFresh) {
        last.steps.push(s);
      } else {
        nextGroups[lastIdx] = { ...last, steps: [...last.steps, s] };
        trailingMsgFresh = true;
      }
    } else {
      nextGroups.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
      trailingMsgFresh = true;
    }
  }

  return {
    steps: nextSteps,
    chat,
    groups: groups ?? prev.groups,
    byToolId: byToolId ?? prev.byToolId,
    firstWorker,
    hasWorker,
    showWorker,
  };
}
