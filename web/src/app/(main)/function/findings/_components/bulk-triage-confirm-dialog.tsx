"use client";

import * as React from "react";

import { EyeOffIcon, TriangleAlertIcon, XIcon } from "lucide-react";

import { FindingTriageFields } from "@/components/finding-triage-fields";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Spinner } from "@/components/ui/spinner";
import {
  type BulkScopeMode,
  type BulkTriagePendingAction,
  buildBulkReviewChecklist,
  createInitialBulkTriageForm,
  defaultBulkScopeMode,
  hasSelectionVisibilityChanged,
  partitionSelectedIds,
  resolveBulkTargetIds,
  type SelectedFindingSummary,
  snapshotSelectionVisibility,
  validateBulkTriageForm,
} from "@/lib/findings-bulk-triage";
import { statusMeta } from "@/lib/status";
import type { BatchFindingTriageExtra, FindingAssignee } from "@/lib/types";

import { MAX_BULK_MUTATION_SIZE } from "./bulk-triage-bar";

export type { BulkTriagePendingAction, SelectedFindingSummary };

interface BulkTriageConfirmDialogProps {
  action: BulkTriagePendingAction;
  selectedIds: string[];
  visibleIds: Set<string>;
  summaries: Record<string, SelectedFindingSummary>;
  assignees: FindingAssignee[];
  submitting: boolean;
  onExcludeId: (id: string) => void;
  onConfirm: (targetIds: string[], extra?: BatchFindingTriageExtra) => void;
  onClose: () => void;
}

export function BulkTriageConfirmDialog({
  action,
  selectedIds,
  visibleIds,
  summaries,
  assignees,
  submitting,
  onExcludeId,
  onConfirm,
  onClose,
}: BulkTriageConfirmDialogProps) {
  const { visibleSelectedIds, hiddenSelectedIds } = React.useMemo(
    () => partitionSelectedIds(selectedIds, visibleIds),
    [selectedIds, visibleIds],
  );

  // When both visible and invisible records are selected, default to "visible"
  // so operators do not accidentally mutate hidden records after filtering/paginating/refreshing.
  const [scopeMode, setScopeMode] = React.useState<BulkScopeMode>(() =>
    defaultBulkScopeMode(visibleSelectedIds.length, hiddenSelectedIds.length),
  );
  const [acknowledgedVisibility, setAcknowledgedVisibility] = React.useState<ReadonlyMap<string, boolean>>(() =>
    snapshotSelectionVisibility(selectedIds, visibleIds),
  );

  const visibilityChanged = React.useMemo(
    () => !submitting && hasSelectionVisibilityChanged(selectedIds, visibleIds, acknowledgedVisibility),
    [acknowledgedVisibility, selectedIds, submitting, visibleIds],
  );
  const effectiveScopeMode: BulkScopeMode | null = visibilityChanged ? null : scopeMode;

  const [form, setForm] = React.useState(createInitialBulkTriageForm);

  const isDelete = action.type === "delete";
  const isAssign = action.type === "assign";
  const targetStatusLabel = action.type === "status" ? statusMeta("finding", action.status).label : "";
  const { targetIds, hiddenInTarget } = React.useMemo(
    () => resolveBulkTargetIds(selectedIds, visibleIds, effectiveScopeMode),
    [effectiveScopeMode, selectedIds, visibleIds],
  );
  const validation = React.useMemo(
    () => validateBulkTriageForm(action, form, targetIds, targetStatusLabel),
    [action, form, targetIds, targetStatusLabel],
  );
  const showScopeSelector =
    hiddenSelectedIds.length > 0 && (visibleSelectedIds.length > 0 || effectiveScopeMode === "visible");
  const checklistIds = visibilityChanged && !showScopeSelector ? selectedIds : targetIds;
  const reviewItems = React.useMemo(
    () => buildBulkReviewChecklist(checklistIds, visibleIds, summaries),
    [checklistIds, summaries, visibleIds],
  );
  const hiddenInChecklist = visibilityChanged && !showScopeSelector ? hiddenSelectedIds.length : hiddenInTarget;
  const exceedsLimit = targetIds.length > MAX_BULK_MUTATION_SIZE;

  function handleScopeModeChange(nextMode: BulkScopeMode) {
    setScopeMode(nextMode);
    setAcknowledgedVisibility(snapshotSelectionVisibility(selectedIds, visibleIds));
  }

  function handleAcknowledgeScopeChange() {
    setScopeMode(defaultBulkScopeMode(visibleSelectedIds.length, hiddenSelectedIds.length));
    setAcknowledgedVisibility(snapshotSelectionVisibility(selectedIds, visibleIds));
  }

  let warningText = "";
  if (visibilityChanged) {
    if (showScopeSelector) {
      warningText = `确认期间列表已刷新，部分已选记录的可见状态发生变化（当前共 ${selectedIds.length} 条，其中 ${visibleSelectedIds.length} 条可见、${hiddenSelectedIds.length} 条不可见）。请重新选择实际生效范围后再提交。`;
    } else if (hiddenSelectedIds.length > 0) {
      warningText = `确认期间列表已刷新，已选的 ${selectedIds.length} 条记录均已离开当前视图/分页（当前不可见）。请核对下方列表并点击「确认最新范围」后再提交。`;
    } else {
      warningText = `确认期间列表已刷新，已选记录的可见状态发生变化（当前全部 ${selectedIds.length} 条均在视图中可见）。请核对下方列表并点击「确认最新范围」后再提交。`;
    }
  } else if (hiddenSelectedIds.length > 0) {
    if (visibleSelectedIds.length > 0 && effectiveScopeMode === "visible") {
      warningText = `当前已选共 ${selectedIds.length} 条，其中 ${hiddenSelectedIds.length} 条在当前视图/分页不可见（可能来自其他分页、折叠分组、已变更的筛选条件或刷新前勾选）。当前仅操作可见的 ${visibleSelectedIds.length} 条，如需包含不可见记录请手动切换为「全部已选」。`;
    } else if (visibleSelectedIds.length > 0) {
      warningText = `当前已选共 ${selectedIds.length} 条，其中 ${hiddenSelectedIds.length} 条在当前视图/分页不可见（可能来自其他分页、折叠分组、已变更的筛选条件或刷新前勾选）。当前范围将包含这 ${hiddenSelectedIds.length} 条不可见记录，请核对下方列表后再确认提交。`;
    } else if (effectiveScopeMode === "visible") {
      warningText = `当前已选的 ${selectedIds.length} 条记录在当前视图/分页中均不可见。当前范围仅限可见记录（0 条），如需操作不可见记录请手动切换为「全部已选」并核对列表。`;
    } else {
      warningText = `当前已选的 ${selectedIds.length} 条记录在当前视图/分页中均不可见（可能来自其他分页、折叠分组、已变更的筛选条件或刷新前勾选）。当前范围将操作这 ${selectedIds.length} 条不可见记录，请核对下方列表后再确认提交。`;
    }
  }

  let checklistHeading = `本次将${isDelete ? "删除" : "修改"}的记录（共 ${targetIds.length} 条）`;
  if (visibilityChanged && showScopeSelector) {
    checklistHeading = `本次将${isDelete ? "删除" : "修改"}的记录（待重新选择范围）`;
  } else if (visibilityChanged) {
    checklistHeading = `当前已选记录（共 ${checklistIds.length} 条，待确认最新范围）`;
  }

  let confirmLabel = `确认修改 ${targetIds.length} 条`;
  if (submitting) {
    confirmLabel = isDelete ? "删除中…" : "更新中…";
  } else if (visibilityChanged) {
    confirmLabel = showScopeSelector ? "请先重新选择范围" : "请先确认最新范围";
  } else if (isDelete) {
    confirmLabel = `确认删除 ${targetIds.length} 条漏洞`;
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !submitting) onClose();
      }}
    >
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            <span>
              {isDelete
                ? "确认批量删除漏洞"
                : isAssign
                  ? "确认批量指派负责人与 SLA"
                  : `确认批量修改状态为「${targetStatusLabel}」`}
            </span>
            {action.type === "status" ? <StatusBadge domain="finding" value={action.status} dot /> : null}
          </DialogTitle>
          <DialogDescription>
            {isDelete
              ? "将在单个事务中永久删除所选漏洞及其来源探索节点，删除后无法恢复。提交前请确认实际删除范围。"
              : isAssign
                ? "将在单个事务中更新所选漏洞的负责人与 SLA 截止日期，不改变处置状态。提交前请确认实际修改范围。"
                : validation.requiresRationale
                  ? "将在单个事务中更新所选漏洞的处置状态并记录研判依据。提交前请确认实际修改范围。"
                  : "将在单个事务中更新所选漏洞的处置状态并同步登记通知事件。提交前请确认实际修改范围。"}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          {warningText && (
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200">
              <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <div className="flex min-w-0 flex-1 flex-col gap-2">
                <p className="leading-relaxed">{warningText}</p>
                {visibilityChanged && !showScopeSelector && (
                  <div>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      disabled={submitting}
                      onClick={handleAcknowledgeScopeChange}
                    >
                      确认最新范围
                    </Button>
                  </div>
                )}
              </div>
            </div>
          )}

          {showScopeSelector && (
            <div className="flex flex-col gap-2 rounded-lg border bg-muted/30 px-3 py-2.5">
              <span className="text-xs font-medium text-muted-foreground">实际生效范围</span>
              <RadioGroup
                value={effectiveScopeMode ?? ""}
                onValueChange={(value) => handleScopeModeChange(value as BulkScopeMode)}
                className="gap-2"
              >
                <label htmlFor="bulk-scope-visible" className="flex cursor-pointer items-center gap-2 text-sm">
                  <RadioGroupItem id="bulk-scope-visible" value="visible" disabled={submitting} />
                  <span>仅当前可见（{visibleSelectedIds.length} 条）</span>
                </label>
                <label htmlFor="bulk-scope-all" className="flex cursor-pointer items-center gap-2 text-sm">
                  <RadioGroupItem id="bulk-scope-all" value="all" disabled={submitting} />
                  <span>
                    全部已选（{selectedIds.length} 条，含 {hiddenSelectedIds.length} 条当前不可见）
                  </span>
                </label>
              </RadioGroup>
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
              <span className="font-medium tabular-nums">{checklistHeading}</span>
              {hiddenInChecklist > 0 && (
                <span className="inline-flex items-center gap-1 text-amber-700 tabular-nums dark:text-amber-300">
                  <EyeOffIcon className="size-3.5" aria-hidden="true" />含 {hiddenInChecklist} 条当前不可见
                </span>
              )}
            </div>

            {reviewItems.length === 0 ? (
              <div className="rounded-md border border-dashed py-6 text-center text-xs text-muted-foreground">
                {visibilityChanged && showScopeSelector
                  ? "列表范围已变化，请先在上方重新选择实际生效范围"
                  : "当前范围内没有待处理的记录"}
              </div>
            ) : (
              <ul className={`${isDelete ? "max-h-56" : "max-h-40"} divide-y overflow-y-auto rounded-md border`}>
                {reviewItems.map(({ id, title, summary, visible }) => (
                  <li key={id} className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="shrink-0 font-mono text-muted-foreground tabular-nums">#{id}</span>
                      {summary && <StatusBadge domain="severity" value={summary.severity} dot />}
                      <span className="truncate font-medium" title={title}>
                        {title}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {summary && <StatusBadge domain="finding" value={summary.status} />}
                      {!visible && (
                        <span className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                          <EyeOffIcon className="size-3" aria-hidden="true" />
                          当前不可见
                        </span>
                      )}
                      <Button
                        type="button"
                        size="icon-xs"
                        variant="ghost"
                        disabled={submitting}
                        aria-label={`移出漏洞 #${id}`}
                        onClick={() => onExcludeId(id)}
                      >
                        <XIcon className="size-3.5" />
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {!isDelete && (
            <FindingTriageFields
              mode={isAssign ? "assign" : "status"}
              targetStatus={action.type === "status" ? action.status : undefined}
              value={form}
              assignees={assignees}
              validation={validation}
              disabled={submitting}
              onChange={setForm}
            />
          )}

          {exceedsLimit && (
            <p className="text-xs text-destructive">
              单次最多支持 {MAX_BULK_MUTATION_SIZE} 条，当前范围共 {targetIds.length} 条，请缩小范围后再提交。
            </p>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            取消
          </Button>
          <Button
            variant={isDelete ? "destructive" : "default"}
            disabled={submitting || visibilityChanged || targetIds.length === 0 || exceedsLimit || !validation.valid}
            onClick={() => onConfirm(targetIds, isDelete ? undefined : validation.payload)}
          >
            {submitting && <Spinner data-icon="inline-start" />}
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
