"use client";

import * as React from "react";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { roleDisplayLabel } from "@/lib/finding-sla";
import {
  BULK_ASSIGNEE_KEEP,
  BULK_ASSIGNEE_UNASSIGN,
  type BulkTriageFormState,
  type BulkTriageValidationResult,
} from "@/lib/findings-bulk-triage";
import type { FindingAssignee, FindingStatus } from "@/lib/types";

export interface FindingTriageFieldsProps {
  mode: "status" | "assign";
  targetStatus?: FindingStatus;
  value: BulkTriageFormState;
  assignees: FindingAssignee[];
  validation: BulkTriageValidationResult;
  disabled?: boolean;
  onChange: (next: BulkTriageFormState) => void;
}

export function FindingTriageFields({
  mode,
  targetStatus,
  value,
  assignees,
  validation,
  disabled = false,
  onChange,
}: FindingTriageFieldsProps) {
  const [noteTouched, setNoteTouched] = React.useState(false);

  const isDuplicate = mode === "status" && targetStatus === "duplicate";
  const isRiskAccepted = mode === "status" && targetStatus === "risk_accepted";
  const requiresRationale = validation.requiresRationale;
  const notePlaceholder =
    mode === "assign"
      ? "可选：说明批量指派负责人或调整 SLA 的原因，将同步写入每条漏洞的活动时间线…"
      : targetStatus === "false_positive"
        ? "例如：WAF 拦截测试流量导致误报，已在预发环境确认不可利用…"
        : targetStatus === "risk_accepted"
          ? "例如：仅内网运维网段可访问，已配置白名单与 WAF 防护，本季度接受风险…"
          : targetStatus === "duplicate"
            ? "例如：与规范漏洞同一根因和接口参数，合并追踪修复…"
            : "可选：补充研判说明，将同步写入所选漏洞的活动时间线…";

  const showNoteError = Boolean(validation.fieldErrors.note && noteTouched);
  const duplicateError = validation.fieldErrors.duplicateOf;
  const metadataError = validation.fieldErrors.metadata;

  const noteField = (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor="bulk-triage-note">
        {requiresRationale ? (
          <>
            研判依据 <span className="text-destructive">*</span>
          </>
        ) : (
          "研判备注（可选）"
        )}
      </Label>
      <Textarea
        id="bulk-triage-note"
        value={value.note}
        onChange={(e) => {
          setNoteTouched(true);
          onChange({ ...value, note: e.target.value });
        }}
        onBlur={() => setNoteTouched(true)}
        rows={3}
        placeholder={notePlaceholder}
        disabled={disabled}
        aria-invalid={showNoteError || undefined}
      />
      {showNoteError ? (
        <p role="alert" className="text-xs text-destructive">
          {validation.fieldErrors.note}
        </p>
      ) : null}
    </div>
  );

  const assigneeField = (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor="bulk-triage-assignee">{mode === "assign" ? "负责人" : "负责人（可选）"}</Label>
      <Select
        value={value.assigneeValue}
        onValueChange={(nextValue) => onChange({ ...value, assigneeValue: nextValue })}
        disabled={disabled}
      >
        <SelectTrigger id="bulk-triage-assignee" className="w-full">
          <SelectValue placeholder="保持不变" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={BULK_ASSIGNEE_KEEP}>保持不变</SelectItem>
          {assignees.map((user) => {
            const label = user.display_name?.trim() || user.username;
            return (
              <SelectItem key={user.id} value={user.id}>
                {label}（{roleDisplayLabel(user.role)}）
              </SelectItem>
            );
          })}
          <SelectItem value={BULK_ASSIGNEE_UNASSIGN}>取消指派</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );

  const slaField = (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor="bulk-triage-sla">{mode === "assign" ? "SLA 截止日期" : "SLA 截止日期（可选）"}</Label>
      <Input
        id="bulk-triage-sla"
        type="date"
        value={value.slaDueAt}
        onChange={(e) => onChange({ ...value, slaDueAt: e.target.value })}
        disabled={disabled}
        className="tabular-nums"
      />
    </div>
  );

  if (mode === "assign") {
    return (
      <div className="flex flex-col gap-3.5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {assigneeField}
          {slaField}
        </div>
        {metadataError ? <p className="text-xs text-muted-foreground">{metadataError}</p> : null}
        {noteField}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3.5">
      {noteField}

      {isDuplicate ? (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="bulk-triage-duplicate-of">规范漏洞 ID（可选）</Label>
              <Input
                id="bulk-triage-duplicate-of"
                value={value.duplicateOf}
                onChange={(e) => onChange({ ...value, duplicateOf: e.target.value })}
                placeholder="输入规范漏洞编号，例如 42"
                disabled={disabled}
                aria-invalid={Boolean(duplicateError) || undefined}
                className="tabular-nums"
              />
              {duplicateError ? (
                <p role="alert" className="text-xs text-destructive">
                  {duplicateError}
                </p>
              ) : null}
            </div>
            {assigneeField}
          </div>
          {slaField}
        </>
      ) : isRiskAccepted ? (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="bulk-triage-risk-until">风险接受截止日期（可选）</Label>
              <Input
                id="bulk-triage-risk-until"
                type="date"
                value={value.riskAcceptedUntil}
                onChange={(e) => onChange({ ...value, riskAcceptedUntil: e.target.value })}
                disabled={disabled}
                className="tabular-nums"
              />
            </div>
            {assigneeField}
          </div>
          {slaField}
        </>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {assigneeField}
          {slaField}
        </div>
      )}
    </div>
  );
}
