import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("./") && !specifier.endsWith(".ts") && !specifier.endsWith(".mjs")) {
      return nextResolve(`${specifier}.ts`, context);
    }
    return nextResolve(specifier, context);
  },
});

const {
  BULK_ASSIGNEE_KEEP,
  BULK_ASSIGNEE_UNASSIGN,
  buildBulkReviewChecklist,
  createInitialBulkTriageForm,
  defaultBulkScopeMode,
  hasSelectionVisibilityChanged,
  partitionSelectedIds,
  pruneSelectionAfterBatchDelete,
  pruneSelectionAfterBatchStatus,
  resolveBulkTargetIds,
  snapshotSelectionVisibility,
  syncSelectedSummaries,
  validateBulkTriageForm,
} = await import("./findings-bulk-triage.ts");

const finding = (id, overrides = {}) => ({
  finding_id: id,
  name: `Finding ${id}`,
  vulnclass: "SQL Injection",
  severity: "high",
  status: "pending",
  task_id: "101",
  ...overrides,
});

test("cross-page selection tracks hidden count, retains page-1 summaries, and defaults to visible-only scope", () => {
  const page1 = [
    finding("1", { name: "Admin Auth Bypass", severity: "critical" }),
    finding("2", { name: "Stored XSS in Comments", severity: "medium" }),
  ];
  const page2 = [
    finding("3", { name: "SSRF in Webhook", severity: "high" }),
    finding("4", { name: "Open Redirect", severity: "low" }),
  ];

  // Operator selects #1 on page 1.
  let selected = new Set(["1"]);
  let summaries = syncSelectedSummaries({}, selected, page1);
  assert.equal(summaries["1"].name, "Admin Auth Bypass");
  assert.equal(summaries["1"].severity, "critical");

  // Operator navigates to page 2 and selects #3; #1 is no longer visible.
  selected = new Set(["1", "3"]);
  summaries = syncSelectedSummaries(summaries, selected, page2);
  const visibleOnPage2 = new Set(page2.map((f) => f.finding_id));

  const partition = partitionSelectedIds([...selected], visibleOnPage2);
  assert.deepEqual(partition.visibleSelectedIds, ["3"]);
  assert.deepEqual(partition.hiddenSelectedIds, ["1"]);

  // Default scope must protect off-page #1 from accidental deletion.
  const initialMode = defaultBulkScopeMode(partition.visibleSelectedIds.length, partition.hiddenSelectedIds.length);
  assert.equal(initialMode, "visible");

  const visibleScope = resolveBulkTargetIds([...selected], visibleOnPage2, initialMode);
  assert.deepEqual(visibleScope.targetIds, ["3"]);
  assert.equal(visibleScope.visibleInTarget, 1);
  assert.equal(visibleScope.hiddenInTarget, 0);

  // If operator explicitly opts into "all", checklist clearly labels #1 as hidden with preserved metadata.
  const allScope = resolveBulkTargetIds([...selected], visibleOnPage2, "all");
  assert.deepEqual(allScope.targetIds, ["1", "3"]);
  assert.equal(allScope.visibleInTarget, 1);
  assert.equal(allScope.hiddenInTarget, 1);

  const checklist = buildBulkReviewChecklist(allScope.targetIds, visibleOnPage2, summaries);
  assert.deepEqual(
    checklist.map((item) => ({
      id: item.id,
      title: item.title,
      severity: item.summary?.severity,
      visible: item.visible,
    })),
    [
      { id: "1", title: "Admin Auth Bypass", severity: "critical", visible: false },
      { id: "3", title: "SSRF in Webhook", severity: "high", visible: true },
    ],
  );
});

test("filter switch hiding all selected items surfaces full invisible count and reviewable checklist", () => {
  const initialResults = [
    finding("10", { name: "Weak Password Policy", severity: "low", status: "pending" }),
    finding("11", { name: "Missing CSP Header", severity: "low", status: "confirmed" }),
  ];
  const criticalFilterResults = [finding("20", { name: "RCE via Deserialization", severity: "critical" })];

  const selected = new Set(["10", "11"]);
  let summaries = syncSelectedSummaries({}, selected, initialResults);

  // Operator switches severity filter to critical; none of the selected items match.
  summaries = syncSelectedSummaries(summaries, selected, criticalFilterResults);
  const visibleAfterFilter = new Set(criticalFilterResults.map((f) => f.finding_id));

  const partition = partitionSelectedIds([...selected], visibleAfterFilter);
  assert.deepEqual(partition.visibleSelectedIds, []);
  assert.deepEqual(partition.hiddenSelectedIds, ["10", "11"]);

  // When 0 visible items are selected, default mode shows all hidden selections so the operator can inspect/exclude them.
  const mode = defaultBulkScopeMode(partition.visibleSelectedIds.length, partition.hiddenSelectedIds.length);
  assert.equal(mode, "all");

  const resolved = resolveBulkTargetIds([...selected], visibleAfterFilter, mode);
  assert.deepEqual(resolved.targetIds, ["10", "11"]);
  assert.equal(resolved.visibleInTarget, 0);
  assert.equal(resolved.hiddenInTarget, 2);

  const checklist = buildBulkReviewChecklist(resolved.targetIds, visibleAfterFilter, summaries);
  assert.equal(checklist.length, 2);
  assert.equal(checklist[0].title, "Weak Password Policy");
  assert.equal(checklist[0].visible, false);
  assert.equal(checklist[1].title, "Missing CSP Header");
  assert.equal(checklist[1].summary?.status, "confirmed");
  assert.equal(checklist[1].visible, false);

  // Excluding one hidden item prunes its summary cleanly.
  const afterExclude = new Set(["11"]);
  const nextSummaries = syncSelectedSummaries(summaries, afterExclude, criticalFilterResults);
  assert.equal(nextSummaries["10"], undefined);
  assert.equal(nextSummaries["11"].name, "Missing CSP Header");
});

test("filter switch with partial overlap prevents accidental deletion of filtered-out items even after excluding visible item", () => {
  const allItems = [
    finding("31", { name: "Critical SQLi", severity: "critical" }),
    finding("32", { name: "Low Info Leak", severity: "low" }),
  ];
  const selected = new Set(["31", "32"]);
  let summaries = syncSelectedSummaries({}, selected, allItems);

  // Switch filter to severity=critical: #31 stays visible, #32 is filtered out.
  const criticalOnly = [allItems[0]];
  summaries = syncSelectedSummaries(summaries, selected, criticalOnly);
  const visibleIds = new Set(["31"]);

  const partition = partitionSelectedIds([...selected], visibleIds);
  assert.deepEqual(partition.visibleSelectedIds, ["31"]);
  assert.deepEqual(partition.hiddenSelectedIds, ["32"]);

  const scopeMode = defaultBulkScopeMode(partition.visibleSelectedIds.length, partition.hiddenSelectedIds.length);
  assert.equal(scopeMode, "visible");

  // Confirming in default "visible" mode deletes only #31 and leaves filtered-out #32 untouched in selection.
  const visibleTarget = resolveBulkTargetIds([...selected], visibleIds, scopeMode);
  assert.deepEqual(visibleTarget.targetIds, ["31"]);

  const remainingAfterDelete = pruneSelectionAfterBatchDelete(selected, {
    deleted_ids: visibleTarget.targetIds,
    missing_ids: [],
  });
  assert.deepEqual([...remainingAfterDelete], ["32"]);

  // If operator excludes the only visible item (#31) while in "visible" mode, targetIds becomes empty
  // rather than silently targeting the hidden item (#32).
  const afterExcludingVisible = resolveBulkTargetIds(["32"], visibleIds, "visible");
  assert.deepEqual(afterExcludingVisible.targetIds, []);
  assert.equal(afterExcludingVisible.hiddenInTarget, 0);
});

test("syncSelectedSummaries falls back to vulnclass or finding ID when name is empty and keeps referential stability", () => {
  const unnamed = finding("41", { name: "", vulnclass: "IDOR" });
  const selected = new Set(["41", "42"]);
  const summaries = syncSelectedSummaries({}, selected, [unnamed]);
  const sameRef = syncSelectedSummaries(summaries, selected, [unnamed]);
  assert.equal(sameRef, summaries);

  const checklist = buildBulkReviewChecklist(["41", "42"], new Set(["41"]), summaries);
  assert.equal(checklist[0].title, "IDOR");
  assert.equal(checklist[0].visible, true);
  assert.equal(checklist[1].title, "漏洞 #42");
  assert.equal(checklist[1].summary, null);
  assert.equal(checklist[1].visible, false);

  const cleared = syncSelectedSummaries(summaries, new Set(), [unnamed]);
  assert.deepEqual(cleared, {});
});

test("pruneSelectionAfterBatchStatus drops items that no longer match active status filter and missing items", () => {
  const selected = new Set(["1", "2", "3", "4"]);

  // Under status=pending filter, moving #1 and #2 to confirmed removes them from selection (along with missing #3),
  // while leaving unselected-for-mutation #4 intact.
  const afterFilteredStatus = pruneSelectionAfterBatchStatus(
    selected,
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: ["3"] },
    "pending",
    "confirmed",
  );
  assert.deepEqual([...afterFilteredStatus], ["4"]);

  // Under status=all filter, only missing_ids are pruned.
  const afterAllStatus = pruneSelectionAfterBatchStatus(
    selected,
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: ["3"] },
    "all",
    "confirmed",
  );
  assert.deepEqual([...afterAllStatus], ["1", "2", "4"]);
});

test("polling refresh hiding a selected item while dialog is open invalidates initial 'all' scope until re-selected", () => {
  const selectedIds = ["101", "102"];
  const initialVisible = new Set(["101", "102"]);

  // Dialog opens with all selected items visible -> initial scopeMode is "all".
  const initialPartition = partitionSelectedIds(selectedIds, initialVisible);
  const initialScopeMode = defaultBulkScopeMode(
    initialPartition.visibleSelectedIds.length,
    initialPartition.hiddenSelectedIds.length,
  );
  assert.equal(initialScopeMode, "all");
  const acknowledgedAtOpen = snapshotSelectionVisibility(selectedIds, initialVisible);
  assert.equal(hasSelectionVisibilityChanged(selectedIds, initialVisible, acknowledgedAtOpen), false);

  // Background polling refreshes and #102 leaves the current list.
  const visibleAfterPoll = new Set(["101"]);
  assert.equal(hasSelectionVisibilityChanged(selectedIds, visibleAfterPoll, acknowledgedAtOpen), true);

  // Because visibility drifted, effectiveScopeMode is null and targetIds MUST NOT silently include hidden #102.
  const invalidated = resolveBulkTargetIds(selectedIds, visibleAfterPoll, null);
  assert.deepEqual(invalidated.targetIds, []);
  assert.equal(invalidated.hiddenInTarget, 0);

  // Operator explicitly re-selects "visible" -> acknowledged snapshot updates and only #101 is targeted.
  const acknowledgedAfterReselect = snapshotSelectionVisibility(selectedIds, visibleAfterPoll);
  assert.equal(hasSelectionVisibilityChanged(selectedIds, visibleAfterPoll, acknowledgedAfterReselect), false);
  const reselectedVisible = resolveBulkTargetIds(selectedIds, visibleAfterPoll, "visible");
  assert.deepEqual(reselectedVisible.targetIds, ["101"]);
  assert.equal(reselectedVisible.hiddenInTarget, 0);

  // Or if operator explicitly re-selects "all", both #101 and hidden #102 are targeted intentionally.
  const reselectedAll = resolveBulkTargetIds(selectedIds, visibleAfterPoll, "all");
  assert.deepEqual(reselectedAll.targetIds, ["101", "102"]);
  assert.equal(reselectedAll.hiddenInTarget, 1);
});

test("user-initiated exclusion does not trigger visibility drift, while polling making all items hidden or visible does", () => {
  const initialSelected = ["201", "202"];
  const visible = new Set(["201"]);
  const acknowledged = snapshotSelectionVisibility(initialSelected, visible);

  // User excludes #201 inside dialog -> remaining #202 still has the same visibility (false), so no drift.
  assert.equal(hasSelectionVisibilityChanged(["202"], visible, acknowledged), false);

  // Polling later makes #202 visible -> visibility flipped from false to true, so drift is detected.
  assert.equal(hasSelectionVisibilityChanged(["202"], new Set(["202"]), acknowledged), true);

  // Polling hiding #201 when both #201 and #202 are selected -> drift is detected.
  assert.equal(hasSelectionVisibilityChanged(initialSelected, new Set(), acknowledged), true);
});

test("validateBulkTriageForm requires non-empty rationale for false_positive, risk_accepted, and duplicate", () => {
  for (const status of ["false_positive", "risk_accepted", "duplicate"]) {
    const emptyForm = createInitialBulkTriageForm();
    const blankRes = validateBulkTriageForm({ type: "status", status }, emptyForm, ["10", "11"]);
    assert.equal(blankRes.valid, false);
    assert.equal(blankRes.requiresRationale, true);
    assert.ok(blankRes.fieldErrors.note);

    const whitespaceRes = validateBulkTriageForm({ type: "status", status }, { ...emptyForm, note: "   \n\t  " }, [
      "10",
      "11",
    ]);
    assert.equal(whitespaceRes.valid, false);
    assert.ok(whitespaceRes.fieldErrors.note);

    const validRes = validateBulkTriageForm(
      { type: "status", status },
      { ...emptyForm, note: "  Verified in staging  " },
      ["10", "11"],
    );
    assert.equal(validRes.valid, true);
    assert.equal(validRes.payload.note, "Verified in staging");
  }

  // Non-rationale statuses allow empty note.
  const confirmedRes = validateBulkTriageForm({ type: "status", status: "confirmed" }, createInitialBulkTriageForm(), [
    "10",
  ]);
  assert.equal(confirmedRes.valid, true);
  assert.equal(confirmedRes.requiresRationale, false);
  assert.deepEqual(confirmedRes.payload, {});
});

test("validateBulkTriageForm validates duplicate_of as positive integer not in targetIds and strips leading #", () => {
  const base = { ...createInitialBulkTriageForm(), note: "Duplicate of canonical" };

  const nonNumeric = validateBulkTriageForm({ type: "status", status: "duplicate" }, { ...base, duplicateOf: "abc" }, [
    "10",
    "42",
  ]);
  assert.equal(nonNumeric.valid, false);
  assert.ok(nonNumeric.fieldErrors.duplicateOf);

  const zero = validateBulkTriageForm({ type: "status", status: "duplicate" }, { ...base, duplicateOf: "0" }, [
    "10",
    "42",
  ]);
  assert.equal(zero.valid, false);
  assert.ok(zero.fieldErrors.duplicateOf);

  const inTarget = validateBulkTriageForm({ type: "status", status: "duplicate" }, { ...base, duplicateOf: "#42" }, [
    "10",
    "42",
  ]);
  assert.equal(inTarget.valid, false);
  assert.ok(inTarget.fieldErrors.duplicateOf);

  // Leading zeros are normalized before checking targetIds and building payload.
  const leadingZeroInTarget = validateBulkTriageForm(
    { type: "status", status: "duplicate" },
    { ...base, duplicateOf: "#042" },
    ["10", "42"],
  );
  assert.equal(leadingZeroInTarget.valid, false);
  assert.ok(leadingZeroInTarget.fieldErrors.duplicateOf);

  const leadingZeroOutsideTarget = validateBulkTriageForm(
    { type: "status", status: "duplicate" },
    { ...base, duplicateOf: "#042" },
    ["10"],
  );
  assert.equal(leadingZeroOutsideTarget.valid, true);
  assert.equal(leadingZeroOutsideTarget.payload.duplicate_of, "42");

  const overflowDup = validateBulkTriageForm(
    { type: "status", status: "duplicate" },
    { ...base, duplicateOf: "99999999999999999999" },
    ["10"],
  );
  assert.equal(overflowDup.valid, false);
  assert.ok(overflowDup.fieldErrors.duplicateOf);

  // Removing #42 from targetIds makes the same canonical ID valid.
  const outsideTarget = validateBulkTriageForm(
    { type: "status", status: "duplicate" },
    { ...base, duplicateOf: "#42" },
    ["10"],
  );
  assert.equal(outsideTarget.valid, true);
  assert.equal(outsideTarget.payload.duplicate_of, "42");
  assert.equal(outsideTarget.payload.note, "Duplicate of canonical");
});

test("validateBulkTriageForm collects risk_accepted_until, assignee_id, and sla_due_at in status and assign modes", () => {
  const riskRes = validateBulkTriageForm(
    { type: "status", status: "risk_accepted" },
    {
      ...createInitialBulkTriageForm(),
      note: "WAF mitigates risk this quarter",
      riskAcceptedUntil: "2026-06-30",
      assigneeValue: "user-1",
      slaDueAt: "2026-07-15",
    },
    ["1", "2"],
  );
  assert.equal(riskRes.valid, true);
  assert.deepEqual(riskRes.payload, {
    note: "WAF mitigates risk this quarter",
    risk_accepted_until: "2026-06-30",
    assignee_id: "user-1",
    sla_due_at: "2026-07-15",
  });

  // Assign mode blocks empty submission when both owner and SLA are unchanged.
  const emptyAssign = validateBulkTriageForm({ type: "assign" }, createInitialBulkTriageForm(), ["1", "2"]);
  assert.equal(emptyAssign.valid, false);
  assert.ok(emptyAssign.fieldErrors.metadata);

  // Assign mode supports unassigning owner and setting SLA without status.
  const unassignRes = validateBulkTriageForm(
    { type: "assign" },
    {
      ...createInitialBulkTriageForm(),
      assigneeValue: BULK_ASSIGNEE_UNASSIGN,
      slaDueAt: "2026-05-01",
      note: "Reassigning sprint queue",
    },
    ["1", "2"],
  );
  assert.equal(unassignRes.valid, true);
  assert.deepEqual(unassignRes.payload, {
    assignee_id: null,
    sla_due_at: "2026-05-01",
    note: "Reassigning sprint queue",
  });

  // Keep assignee + set SLA only omits assignee_id.
  const slaOnlyRes = validateBulkTriageForm(
    { type: "assign" },
    {
      ...createInitialBulkTriageForm(),
      assigneeValue: BULK_ASSIGNEE_KEEP,
      slaDueAt: "2026-05-01",
    },
    ["1"],
  );
  assert.equal(slaOnlyRes.valid, true);
  assert.deepEqual(slaOnlyRes.payload, { sla_due_at: "2026-05-01" });
});

test("pruneSelectionAfterBatchStatus keeps updated items when nextStatus is omitted (metadata-only assign)", () => {
  const selected = new Set(["1", "2", "3"]);
  const afterAssign = pruneSelectionAfterBatchStatus(
    selected,
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: ["3"] },
    "pending",
  );
  assert.deepEqual([...afterAssign], ["1", "2"]);

  // Under active assignee filter, reassigning or unassigning drops items that leave the filter.
  const afterReassignOutOfFilter = pruneSelectionAfterBatchStatus(
    new Set(["1", "2", "3", "4"]),
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: ["3"] },
    "all",
    undefined,
    "user-1",
    null,
  );
  assert.deepEqual([...afterReassignOutOfFilter], ["4"]);

  // Under __unassigned__ filter, assigning a user drops items, while unassigning keeps them.
  const afterAssignFromUnassigned = pruneSelectionAfterBatchStatus(
    new Set(["1", "2", "4"]),
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: [] },
    "all",
    undefined,
    "__unassigned__",
    "user-2",
  );
  assert.deepEqual([...afterAssignFromUnassigned], ["4"]);

  const afterKeepUnassigned = pruneSelectionAfterBatchStatus(
    new Set(["1", "2", "4"]),
    { updated_ids: ["1"], unchanged_ids: ["2"], missing_ids: [] },
    "all",
    undefined,
    "__unassigned__",
    null,
  );
  assert.deepEqual([...afterKeepUnassigned], ["1", "2", "4"]);
});
