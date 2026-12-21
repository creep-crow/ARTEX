import {
  canConfirmTaskArchive,
  confirmedIncludeLLMRecords,
  loadTaskArchivePolicy,
  TASK_ARCHIVE_POLICY_ERROR_FALLBACK,
} from "./task-archive-policy.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("policy load failure blocks confirmation instead of falling back to exclude policy", async () => {
  const loadingState = { status: "loading" };
  assert.equal(canConfirmTaskArchive(loadingState, false), false);
  assert.equal(confirmedIncludeLLMRecords(loadingState), null);

  const errorState = await loadTaskArchivePolicy(async () => {
    throw new Error("settings endpoint unavailable");
  });
  assert.equal(errorState.status, "error");
  assert.match(errorState.message, new RegExp(TASK_ARCHIVE_POLICY_ERROR_FALLBACK));
  assert.match(errorState.message, /settings endpoint unavailable/);
  assert.equal(canConfirmTaskArchive(errorState, false), false);
  assert.equal(confirmedIncludeLLMRecords(errorState), null);
});

test("retry after policy load failure recovers and exposes the exact backend policy", async () => {
  let attempt = 0;
  const fetchSettings = async () => {
    attempt += 1;
    if (attempt === 1) {
      throw new Error("network timeout");
    }
    if (attempt === 2) {
      return { archive_include_llm_records: true };
    }
    return { archive_include_llm_records: false };
  };

  // Initial open fails -> confirmation stays blocked.
  const first = await loadTaskArchivePolicy(fetchSettings);
  assert.equal(first.status, "error");
  assert.equal(canConfirmTaskArchive(first, false), false);
  assert.equal(confirmedIncludeLLMRecords(first), null);

  // Retry succeeds with archive_include_llm_records=true -> confirmation unlocks with true.
  const second = await loadTaskArchivePolicy(fetchSettings);
  assert.deepEqual(second, { status: "ready", includeLLMRecords: true });
  assert.equal(canConfirmTaskArchive(second, false), true);
  assert.equal(canConfirmTaskArchive(second, true), false);
  assert.equal(confirmedIncludeLLMRecords(second), true);

  // Subsequent load with archive_include_llm_records=false -> confirmation unlocks with false.
  const third = await loadTaskArchivePolicy(fetchSettings);
  assert.deepEqual(third, { status: "ready", includeLLMRecords: false });
  assert.equal(canConfirmTaskArchive(third, false), true);
  assert.equal(confirmedIncludeLLMRecords(third), false);
});
