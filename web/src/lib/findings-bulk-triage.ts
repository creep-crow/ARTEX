import { RATIONALE_REQUIRED_STATUSES, UNASSIGNED_ASSIGNEE } from "./finding-sla";
import type { BatchFindingTriageExtra, FindingStatus, Severity } from "./types";

export type BulkScopeMode = "visible" | "all";

export type BulkTriagePendingAction =
  | { type: "status"; status: FindingStatus }
  | { type: "assign" }
  | { type: "delete" };

export const BULK_ASSIGNEE_KEEP = "__keep__";
export const BULK_ASSIGNEE_UNASSIGN = "__unassign__";

export interface BulkTriageFormState {
  note: string;
  duplicateOf: string;
  riskAcceptedUntil: string;
  assigneeValue: string;
  slaDueAt: string;
}

export interface BulkTriageValidationResult {
  valid: boolean;
  requiresRationale: boolean;
  error: string;
  fieldErrors: {
    note?: string;
    duplicateOf?: string;
    metadata?: string;
  };
  payload: BatchFindingTriageExtra;
}

export function createInitialBulkTriageForm(): BulkTriageFormState {
  return {
    note: "",
    duplicateOf: "",
    riskAcceptedUntil: "",
    assigneeValue: BULK_ASSIGNEE_KEEP,
    slaDueAt: "",
  };
}

export function validateBulkTriageForm(
  action: BulkTriagePendingAction,
  form: BulkTriageFormState,
  targetIds: readonly string[],
  statusLabel?: string,
): BulkTriageValidationResult {
  if (action.type === "delete") {
    return { valid: true, requiresRationale: false, error: "", fieldErrors: {}, payload: {} };
  }

  const fieldErrors: BulkTriageValidationResult["fieldErrors"] = {};
  const payload: BatchFindingTriageExtra = {};
  const trimmedNote = form.note.trim();
  const requiresRationale = action.type === "status" && RATIONALE_REQUIRED_STATUSES.has(action.status);

  if (requiresRationale && !trimmedNote) {
    fieldErrors.note = statusLabel ? `将状态改为「${statusLabel}」前请填写研判依据。` : "变更该状态前请填写研判依据。";
  }
  if (trimmedNote) {
    payload.note = trimmedNote;
  }

  if (action.type === "status" && action.status === "duplicate") {
    const cleanDup = form.duplicateOf.trim().replace(/^#/, "");
    if (cleanDup) {
      const normalizedDup = cleanDup.replace(/^0+/, "");
      const parsedDup = /^\d+$/.test(cleanDup) && normalizedDup ? Number(normalizedDup) : Number.NaN;
      if (!/^\d+$/.test(cleanDup) || !normalizedDup || !Number.isSafeInteger(parsedDup) || parsedDup <= 0) {
        fieldErrors.duplicateOf = "规范漏洞 ID 必须为正整数。";
      } else if (targetIds.includes(normalizedDup)) {
        fieldErrors.duplicateOf = `规范漏洞 #${normalizedDup} 不能同时包含在本次批量修改列表中。`;
      } else {
        payload.duplicate_of = normalizedDup;
      }
    }
  }

  if (action.type === "status" && action.status === "risk_accepted") {
    const cleanRiskUntil = form.riskAcceptedUntil.trim();
    if (cleanRiskUntil) {
      payload.risk_accepted_until = cleanRiskUntil;
    }
  }

  if (form.assigneeValue === BULK_ASSIGNEE_UNASSIGN) {
    payload.assignee_id = null;
  } else if (form.assigneeValue !== BULK_ASSIGNEE_KEEP && form.assigneeValue.trim() !== "") {
    payload.assignee_id = form.assigneeValue.trim();
  }

  const cleanSla = form.slaDueAt.trim();
  if (cleanSla) {
    payload.sla_due_at = cleanSla;
  }

  if (action.type === "assign" && payload.assignee_id === undefined && payload.sla_due_at === undefined) {
    fieldErrors.metadata = "请至少选择负责人（含取消指派）或设置 SLA 截止日期。";
  }

  const error = fieldErrors.note ?? fieldErrors.duplicateOf ?? fieldErrors.metadata ?? "";
  return {
    valid: !error,
    requiresRationale,
    error,
    fieldErrors,
    payload,
  };
}

export interface SelectedFindingSummary {
  id: string;
  name: string;
  vulnclass: string;
  severity: Severity;
  status: FindingStatus;
  task_id: string | null;
}

export interface FindingSummarySource {
  finding_id?: string | null;
  name?: string | null;
  vulnclass: string;
  severity: Severity;
  status: FindingStatus;
  task_id?: string | null;
}

export interface BulkSelectionPartition {
  visibleSelectedIds: string[];
  hiddenSelectedIds: string[];
}

export interface BulkTargetScope {
  targetIds: string[];
  visibleInTarget: number;
  hiddenInTarget: number;
}

export interface BulkReviewItem {
  id: string;
  title: string;
  summary: SelectedFindingSummary | null;
  visible: boolean;
}

export function partitionSelectedIds(
  selectedIds: readonly string[],
  visibleIds: ReadonlySet<string>,
): BulkSelectionPartition {
  const visibleSelectedIds: string[] = [];
  const hiddenSelectedIds: string[] = [];
  for (const id of selectedIds) {
    if (visibleIds.has(id)) {
      visibleSelectedIds.push(id);
    } else {
      hiddenSelectedIds.push(id);
    }
  }
  return { visibleSelectedIds, hiddenSelectedIds };
}

export function snapshotSelectionVisibility(
  selectedIds: readonly string[],
  visibleIds: ReadonlySet<string>,
): ReadonlyMap<string, boolean> {
  const snapshot = new Map<string, boolean>();
  for (const id of selectedIds) {
    snapshot.set(id, visibleIds.has(id));
  }
  return snapshot;
}

/**
 * Detects whether any currently selected item's visibility changed compared to
 * the last snapshot acknowledged by the operator (e.g. due to background
 * polling while the confirmation dialog is open). Removing an item via
 * user-initiated exclusion does not trigger drift for the remaining items.
 */
export function hasSelectionVisibilityChanged(
  selectedIds: readonly string[],
  visibleIds: ReadonlySet<string>,
  acknowledged: ReadonlyMap<string, boolean>,
): boolean {
  for (const id of selectedIds) {
    const prevVisible = acknowledged.get(id);
    if (prevVisible === undefined || prevVisible !== visibleIds.has(id)) {
      return true;
    }
  }
  return false;
}

/**
 * When both visible and invisible records are selected, default to "visible"
 * so operators do not accidentally mutate or delete hidden records after
 * paginating, collapsing groups, switching filters, or refreshing.
 */
export function defaultBulkScopeMode(visibleCount: number, hiddenCount: number): BulkScopeMode {
  return hiddenCount > 0 && visibleCount > 0 ? "visible" : "all";
}

export function resolveBulkTargetIds(
  selectedIds: readonly string[],
  visibleIds: ReadonlySet<string>,
  scopeMode: BulkScopeMode | null,
): BulkTargetScope {
  if (scopeMode === null) {
    return { targetIds: [], visibleInTarget: 0, hiddenInTarget: 0 };
  }
  const { visibleSelectedIds } = partitionSelectedIds(selectedIds, visibleIds);
  const targetIds = scopeMode === "visible" ? visibleSelectedIds : [...selectedIds];
  let visibleInTarget = 0;
  let hiddenInTarget = 0;
  for (const id of targetIds) {
    if (visibleIds.has(id)) visibleInTarget++;
    else hiddenInTarget++;
  }
  return { targetIds, visibleInTarget, hiddenInTarget };
}

export function buildBulkReviewChecklist(
  targetIds: readonly string[],
  visibleIds: ReadonlySet<string>,
  summaries: Record<string, SelectedFindingSummary>,
): BulkReviewItem[] {
  return targetIds.map((id) => {
    const summary = summaries[id] ?? null;
    const title = summary ? summary.name || summary.vulnclass || `漏洞 #${id}` : `漏洞 #${id}`;
    return {
      id,
      title,
      summary,
      visible: visibleIds.has(id),
    };
  });
}

export function syncSelectedSummaries(
  prev: Record<string, SelectedFindingSummary>,
  selectedIds: ReadonlySet<string>,
  visibleFindings: readonly FindingSummarySource[],
): Record<string, SelectedFindingSummary> {
  if (selectedIds.size === 0) {
    return Object.keys(prev).length === 0 ? prev : {};
  }
  const visibleById = new Map<string, FindingSummarySource>();
  for (const item of visibleFindings) {
    if (item.finding_id) visibleById.set(item.finding_id, item);
  }
  let changed = false;
  const next: Record<string, SelectedFindingSummary> = {};
  for (const id of selectedIds) {
    const live = visibleById.get(id);
    if (live) {
      const summary: SelectedFindingSummary = {
        id,
        name: live.name ?? "",
        vulnclass: live.vulnclass,
        severity: live.severity,
        status: live.status,
        task_id: live.task_id ?? null,
      };
      const old = prev[id];
      if (
        !old ||
        old.name !== summary.name ||
        old.vulnclass !== summary.vulnclass ||
        old.severity !== summary.severity ||
        old.status !== summary.status ||
        old.task_id !== summary.task_id
      ) {
        changed = true;
      }
      next[id] = summary;
    } else if (prev[id]) {
      next[id] = prev[id];
    }
  }
  if (!changed && Object.keys(next).length === Object.keys(prev).length) {
    return prev;
  }
  return next;
}

export function pruneSelectionAfterBatchDelete(
  selectedIds: ReadonlySet<string>,
  result: { deleted_ids: readonly string[]; missing_ids: readonly string[] },
): Set<string> {
  const removed = new Set<string>([...result.deleted_ids, ...result.missing_ids]);
  const next = new Set(selectedIds);
  for (const id of removed) next.delete(id);
  return next;
}

export function pruneSelectionAfterBatchStatus(
  selectedIds: ReadonlySet<string>,
  result: {
    missing_ids: readonly string[];
    updated_ids: readonly string[];
    unchanged_ids: readonly string[];
  },
  activeStatusFilter: "all" | FindingStatus,
  nextStatus?: FindingStatus,
  activeAssigneeFilter = "all",
  nextAssigneeId?: string | null,
): Set<string> {
  const dropFromSelection = new Set<string>(result.missing_ids);
  const statusMismatch = Boolean(nextStatus && activeStatusFilter !== "all" && nextStatus !== activeStatusFilter);
  const assigneeMismatch =
    nextAssigneeId !== undefined &&
    activeAssigneeFilter !== "all" &&
    (activeAssigneeFilter === UNASSIGNED_ASSIGNEE
      ? nextAssigneeId !== null && nextAssigneeId !== ""
      : nextAssigneeId !== activeAssigneeFilter);
  if (statusMismatch || assigneeMismatch) {
    for (const id of result.updated_ids) dropFromSelection.add(id);
    for (const id of result.unchanged_ids) dropFromSelection.add(id);
  }
  if (dropFromSelection.size === 0) return new Set(selectedIds);
  const next = new Set(selectedIds);
  for (const id of dropFromSelection) next.delete(id);
  return next;
}
