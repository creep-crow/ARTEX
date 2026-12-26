import { groupSteps, updateTranscriptGroups } from "./transcript-groups.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

/**
 * Verbatim reference implementation of the original full-pass groupSteps
 * to verify 100% behavioral equivalence across all scenarios.
 */
function referenceGroupSteps(steps, chat) {
  const out = [];
  const byToolId = new Map();
  for (const s of steps) {
    if (s.kind === "usage") continue;
    if (s.kind === "round") {
      out.push({ type: "round", key: s.seq, label: s.summary || "新一轮" });
      continue;
    }
    if (s.kind === "intercept_request") {
      out.push({ type: "intercept", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      out.push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      continue;
    }
    if (s.kind === "result" || (chat && s.kind === "text")) {
      out.push({ type: "answer", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "tool_use") {
      const g = { type: "tool", key: s.seq, worker: s.worker, use: s };
      if (s.tool_use_id) byToolId.set(s.tool_use_id, g);
      out.push(g);
      continue;
    }
    if (s.kind === "tool_result") {
      const g = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      if (g && !g.result) g.result = s;
      else out.push({ type: "tool", key: s.seq, worker: s.worker, result: s });
      continue;
    }
    const last = out[out.length - 1];
    if (last && last.type === "msg" && last.worker === s.worker) last.steps.push(s);
    else out.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
  }
  return out;
}

function referenceShowWorker(steps) {
  return new Set(steps.map((a) => a.worker)).size > 1;
}

const makeStep = (seq, kind = "text", extra = {}) => ({
  seq,
  kind,
  worker: "mainagent",
  ts: `2026-12-26T08:00:${String(seq % 60).padStart(2, "0")}Z`,
  summary: `${kind}-${seq}`,
  ...extra,
});

function buildRealisticSteps(count, worker = "work#1") {
  const steps = [];
  for (let i = 0; i < count; i++) {
    const mod = i % 10;
    if (mod === 0) {
      steps.push(makeStep(i + 1, "user", { worker }));
    } else if (mod === 1) {
      steps.push(makeStep(i + 1, "thinking", { worker }));
    } else if (mod === 2) {
      steps.push(makeStep(i + 1, "tool_use", { worker, tool: "Bash", tool_use_id: `tu-${i}` }));
    } else if (mod === 3) {
      steps.push(makeStep(i + 1, "tool_use", { worker, tool: "Read", tool_use_id: `tu-${i}` }));
    } else if (mod === 4) {
      steps.push(makeStep(i + 1, "tool_result", { worker, tool: "Read", tool_use_id: `tu-${i - 1}` }));
    } else if (mod === 5) {
      steps.push(makeStep(i + 1, "tool_result", { worker, tool: "Bash", tool_use_id: `tu-${i - 3}` }));
    } else if (mod === 6) {
      steps.push(makeStep(i + 1, "usage", { worker, input_tokens: 100, output_tokens: 20 }));
    } else if (mod === 7) {
      steps.push(makeStep(i + 1, "intercept_request", { worker, summary: `工具 Bash 请求审批 (#${i})` }));
    } else if (mod === 8) {
      steps.push(makeStep(i + 1, "text", { worker }));
    } else {
      steps.push(makeStep(i + 1, "result", { worker }));
    }
  }
  return steps;
}

test("updateTranscriptGroups preserves exact Group identities on streaming appends across 200 and 500 steps", () => {
  for (const baseCount of [200, 500]) {
    const initial = buildRealisticSteps(baseCount, "mainagent");
    let state = updateTranscriptGroups(null, initial, true);
    assert.deepEqual(state.groups, referenceGroupSteps(initial, true));
    assert.equal(state.showWorker, referenceShowWorker(initial));

    const prevGroups = state.groups;
    const appended = [
      ...initial,
      makeStep(baseCount + 1, "thinking", { worker: "mainagent" }),
      makeStep(baseCount + 2, "text", { worker: "mainagent" }),
    ];
    state = updateTranscriptGroups(state, appended, true);
    assert.deepEqual(state.groups, referenceGroupSteps(appended, true));
    assert.equal(state.showWorker, referenceShowWorker(appended));

    // Every historical group reference must be strictly preserved.
    for (let i = 0; i < prevGroups.length; i++) {
      assert.equal(state.groups[i], prevGroups[i], `group[${i}] identity changed on append (N=${baseCount})`);
    }
    assert.equal(state.groups.length, prevGroups.length + 2);
  }
});

test("updateTranscriptGroups binds parallel tool_result immutably without mutating prior Group", () => {
  const s1 = makeStep(1, "tool_use", { worker: "work#1", tool: "Bash", tool_use_id: "t1" });
  const s2 = makeStep(2, "tool_use", { worker: "work#1", tool: "Read", tool_use_id: "t2" });
  const s3 = makeStep(3, "thinking", { worker: "work#1" });

  const state1 = updateTranscriptGroups(null, [s1, s2, s3], false);
  const oldT1 = state1.groups[0];
  const oldT2 = state1.groups[1];
  const oldMsg = state1.groups[2];

  // Out-of-order parallel tool_result arrives for t2 first, plus an orphan result.
  const s4 = makeStep(4, "tool_result", { worker: "work#1", tool: "Read", tool_use_id: "t2" });
  const s5 = makeStep(5, "tool_result", { worker: "work#1", tool: "Read", tool_use_id: "orphan" });
  const steps2 = [s1, s2, s3, s4, s5];
  const state2 = updateTranscriptGroups(state1, steps2, false);

  assert.deepEqual(state2.groups, referenceGroupSteps(steps2, false));
  // Unchanged groups keep identity.
  assert.equal(state2.groups[0], oldT1);
  assert.equal(state2.groups[2], oldMsg);
  // Bound tool group gets a new object reference, and the old object was NOT mutated.
  assert.notEqual(state2.groups[1], oldT2);
  assert.equal(oldT2.result, undefined);
  assert.equal(state2.groups[1].result, s4);
  // Duplicate tool_result for already-bound t2 becomes an orphan tool group.
  const s6 = makeStep(6, "tool_result", { worker: "work#1", tool: "Read", tool_use_id: "t2" });
  const steps3 = [...steps2, s6];
  const state3 = updateTranscriptGroups(state2, steps3, false);
  assert.deepEqual(state3.groups, referenceGroupSteps(steps3, false));
  assert.equal(state3.groups[1], state2.groups[1]);
  assert.equal(state3.groups[4].type, "tool");
  assert.equal(state3.groups[4].result, s6);
});

test("updateTranscriptGroups coalesces trailing msg steps immutably", () => {
  const s1 = makeStep(1, "user", { worker: "work#1" });
  const s2 = makeStep(2, "thinking", { worker: "work#1" });
  const state1 = updateTranscriptGroups(null, [s1, s2], false);
  const oldUser = state1.groups[0];
  const oldMsg = state1.groups[1];
  const oldMsgSteps = oldMsg.steps;

  // Append two consecutive msg steps for the same worker in one batch.
  const s3 = makeStep(3, "text", { worker: "work#1" });
  const s4 = makeStep(4, "thinking", { worker: "work#1" });
  const steps2 = [s1, s2, s3, s4];
  const state2 = updateTranscriptGroups(state1, steps2, false);

  assert.deepEqual(state2.groups, referenceGroupSteps(steps2, false));
  assert.equal(state2.groups[0], oldUser);
  assert.notEqual(state2.groups[1], oldMsg);
  assert.deepEqual(oldMsgSteps, [s2]); // prior steps array was NOT mutated
  assert.deepEqual(state2.groups[1].steps, [s2, s3, s4]);

  // Different worker starts a new msg group and flips showWorker to true.
  const s5 = makeStep(5, "text", { worker: "work#2" });
  const steps3 = [...steps2, s5];
  const state3 = updateTranscriptGroups(state2, steps3, false);
  assert.deepEqual(state3.groups, referenceGroupSteps(steps3, false));
  assert.equal(state3.groups[1], state2.groups[1]);
  assert.equal(state3.showWorker, true);
  assert.equal(state3.showWorker, referenceShowWorker(steps3));
});

test("updateTranscriptGroups reuses groups array reference on usage-only appends and identical-item copies", () => {
  const s1 = makeStep(1, "user", { worker: "mainagent" });
  const s2 = makeStep(2, "text", { worker: "mainagent" });
  const state1 = updateTranscriptGroups(null, [s1, s2], true);

  // Identical array reference -> exact same state object.
  assert.equal(updateTranscriptGroups(state1, state1.steps, true), state1);

  // New array with identical items -> reuses groups array reference.
  const copy = [s1, s2];
  const stateCopy = updateTranscriptGroups(state1, copy, true);
  assert.equal(stateCopy.groups, state1.groups);
  assert.equal(stateCopy.steps, copy);

  // Usage-only append -> reuses groups array reference.
  const withUsage = [s1, s2, makeStep(3, "usage", { worker: "mainagent", input_tokens: 50 })];
  const stateUsage = updateTranscriptGroups(state1, withUsage, true);
  assert.equal(stateUsage.groups, state1.groups);
  assert.deepEqual(stateUsage.groups, referenceGroupSteps(withUsage, true));
});

test("updateTranscriptGroups falls back cleanly on reverse pagination prepends, MAX_KEEP trims, out-of-order merges, and chat toggle", () => {
  const initial = buildRealisticSteps(40, "work#1");
  const state1 = updateTranscriptGroups(null, initial, false);

  // 1. Reverse pagination prepend (older steps inserted at index 0).
  const older = [makeStep(-5, "round", { worker: "planner" }), makeStep(-4, "text", { worker: "planner" })];
  const prepended = [...older, ...initial];
  const statePrepended = updateTranscriptGroups(state1, prepended, false);
  assert.deepEqual(statePrepended.groups, referenceGroupSteps(prepended, false));
  assert.equal(statePrepended.showWorker, referenceShowWorker(prepended));

  // 2. MAX_KEEP trimming (head sliced off, new items appended at tail).
  const trimmed = [...initial.slice(10), makeStep(41, "text", { worker: "work#1" })];
  const stateTrimmed = updateTranscriptGroups(state1, trimmed, false);
  assert.deepEqual(stateTrimmed.groups, referenceGroupSteps(trimmed, false));
  assert.equal(stateTrimmed.showWorker, referenceShowWorker(trimmed));

  // 3. Out-of-order seq merge (step inserted in middle) and in-place replacement.
  const inserted = [...initial.slice(0, 15), makeStep(15.5, "text", { worker: "work#2" }), ...initial.slice(15)];
  const stateInserted = updateTranscriptGroups(state1, inserted, false);
  assert.deepEqual(stateInserted.groups, referenceGroupSteps(inserted, false));
  assert.equal(stateInserted.showWorker, referenceShowWorker(inserted));

  const replaced = initial.map((s, idx) => (idx === 5 ? { ...s, summary: "updated-summary" } : s));
  const stateReplaced = updateTranscriptGroups(state1, replaced, false);
  assert.deepEqual(stateReplaced.groups, referenceGroupSteps(replaced, false));

  // 4. Switching chat mode toggles text -> answer vs msg.
  const stateChat = updateTranscriptGroups(state1, initial, true);
  assert.deepEqual(stateChat.groups, referenceGroupSteps(initial, true));
  assert.deepEqual(stateChat.groups, groupSteps(initial, true));

  // 5. Switching to an empty session.
  const stateEmpty = updateTranscriptGroups(state1, [], false);
  assert.deepEqual(stateEmpty.groups, []);
  assert.equal(stateEmpty.showWorker, false);
});

test("source guardrails: Markdown, transcript rows, Intl.DateTimeFormat, and isolated composers are memoized", () => {
  const markdownSrc = readFileSync(new URL("../components/markdown.tsx", import.meta.url), "utf8");
  const transcriptSrc = readFileSync(new URL("../components/transcript.tsx", import.meta.url), "utf8");
  const chatPageSrc = readFileSync(new URL("../app/(main)/chat/page.tsx", import.meta.url), "utf8");
  const sessionsTabSrc = readFileSync(
    new URL("../app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx", import.meta.url),
    "utf8",
  );

  // Requirement 1: Markdown memoized + hoisted remarkPlugins
  assert.match(markdownSrc, /const remarkPlugins = \[remarkGfm\];/);
  assert.match(markdownSrc, /export const Markdown = React\.memo\(function Markdown/);

  // Requirement 2 & 3: Hoisted Intl.DateTimeFormat + React.memo on all transcript components
  assert.match(transcriptSrc, /new Intl\.DateTimeFormat\("zh-CN"/);
  assert.doesNotMatch(transcriptSrc, /toLocaleString\("zh-CN"/);
  for (const name of [
    "ActivityTime",
    "InterceptCard",
    "ToolBlock",
    "MessageBlock",
    "UserRow",
    "AnswerBlock",
    "ExecView",
    "Transcript",
  ]) {
    assert.match(
      transcriptSrc,
      new RegExp(`const ${name} = React\\.memo\\(function ${name}`),
      `${name} must be wrapped in React.memo`,
    );
  }

  // Requirement 7 & 8: Isolated composers + stabilized intentMsg
  assert.match(chatPageSrc, /const ConversationComposer = React\.memo\(function ConversationComposer/);
  assert.match(sessionsTabSrc, /const MainAgentComposer = React\.memo\(function MainAgentComposer/);
  assert.match(sessionsTabSrc, /const WorkerComposer = React\.memo\(function WorkerComposer/);
  assert.match(sessionsTabSrc, /const intentMsg = React\.useMemo<Activity \| null>/);
});
