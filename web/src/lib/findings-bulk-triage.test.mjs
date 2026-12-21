import {
  buildBulkReviewChecklist,
  defaultBulkScopeMode,
  hasSelectionVisibilityChanged,
  partitionSelectedIds,
  pruneSelectionAfterBatchDelete,
  pruneSelectionAfterBatchStatus,
  resolveBulkTargetIds,
  snapshotSelectionVisibility,
  syncSelectedSummaries,
} from "./findings-bulk-triage.ts";
import assert from "node:assert/strict";
import test from "node:test";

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
