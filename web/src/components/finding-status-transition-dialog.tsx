"use client";

import * as React from "react";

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
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { formatDateInputValue } from "@/lib/finding-sla";
import { statusMeta } from "@/lib/status";
import type { FindingStatus } from "@/lib/types";

export interface FindingStatusTransitionPayload {
  status: FindingStatus;
  note: string;
  duplicate_of?: string | null;
  risk_accepted_until?: string | null;
}

interface FindingStatusTransitionDialogProps {
  open: boolean;
  findingId: string;
  findingTitle: string;
  targetStatus: FindingStatus;
  initialDuplicateOf?: string;
  initialRiskAcceptedUntil?: string;
  submitting?: boolean;
  onClose: () => void;
  onSubmit: (payload: FindingStatusTransitionPayload) => Promise<void> | void;
}

export function FindingStatusTransitionDialog({
  open,
  findingId,
  findingTitle,
  targetStatus,
  initialDuplicateOf = "",
  initialRiskAcceptedUntil = "",
  submitting = false,
  onClose,
  onSubmit,
}: FindingStatusTransitionDialogProps) {
  const [note, setNote] = React.useState("");
  const [duplicateOf, setDuplicateOf] = React.useState(initialDuplicateOf);
  const [riskUntil, setRiskUntil] = React.useState(formatDateInputValue(initialRiskAcceptedUntil));
  const [noteError, setNoteError] = React.useState("");
  const [duplicateError, setDuplicateError] = React.useState("");

  React.useEffect(() => {
    if (!open) return;
    setNote("");
    setDuplicateOf(initialDuplicateOf);
    setRiskUntil(formatDateInputValue(initialRiskAcceptedUntil));
    setNoteError("");
    setDuplicateError("");
  }, [initialDuplicateOf, initialRiskAcceptedUntil, open]);

  const statusLabel = statusMeta("finding", targetStatus).label;

  const handleConfirm = async () => {
    const trimmedNote = note.trim();
    if (!trimmedNote) {
      setNoteError(`将状态改为「${statusLabel}」前请填写研判依据。`);
      setDuplicateError("");
      return;
    }
    const cleanDup = duplicateOf.trim().replace(/^#/, "");
    if (targetStatus === "duplicate" && cleanDup) {
      if (!/^\d+$/.test(cleanDup) || Number(cleanDup) <= 0) {
        setNoteError("");
        setDuplicateError("规范漏洞 ID 必须为正整数。");
        return;
      }
      if (cleanDup === findingId) {
        setNoteError("");
        setDuplicateError("漏洞不能将自身标记为重复项。");
        return;
      }
    }
    setNoteError("");
    setDuplicateError("");
    const payload: FindingStatusTransitionPayload = {
      status: targetStatus,
      note: trimmedNote,
    };
    if (targetStatus === "duplicate") {
      payload.duplicate_of = cleanDup || null;
    }
    if (targetStatus === "risk_accepted") {
      payload.risk_accepted_until = riskUntil.trim() || null;
    }
    await onSubmit(payload);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && !submitting) onClose();
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <span>确认变更状态</span>
            <StatusBadge domain="finding" value={targetStatus} dot />
          </DialogTitle>
          <DialogDescription>
            正在更新漏洞 <code className="font-mono text-xs">#{findingId}</code>（{findingTitle}
            ）。请记录研判依据，该说明将同步写入活动时间线供审计复核。
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4 py-1">
          <Field className="gap-1.5" data-invalid={Boolean(noteError)}>
            <FieldLabel htmlFor="triage-transition-note">
              研判依据 <span className="text-destructive">*</span>
            </FieldLabel>
            <Textarea
              id="triage-transition-note"
              value={note}
              onChange={(e) => {
                setNote(e.target.value);
                if (noteError) setNoteError("");
              }}
              rows={3}
              placeholder={
                targetStatus === "false_positive"
                  ? "例如：WAF 拦截测试流量导致误报，已在预发环境确认不可利用…"
                  : targetStatus === "risk_accepted"
                    ? "例如：仅内网管理接口受影响，已配置访问控制并接受当前风险…"
                    : "例如：与规范漏洞同一根因和接口参数，合并追踪修复…"
              }
              disabled={submitting}
            />
            {noteError ? <FieldError className="text-xs">{noteError}</FieldError> : null}
          </Field>

          {targetStatus === "duplicate" ? (
            <Field className="gap-1.5" data-invalid={Boolean(duplicateError)}>
              <FieldLabel htmlFor="triage-duplicate-id">规范漏洞 ID（可选）</FieldLabel>
              <Input
                id="triage-duplicate-id"
                value={duplicateOf}
                onChange={(e) => {
                  setDuplicateOf(e.target.value);
                  if (duplicateError) setDuplicateError("");
                }}
                placeholder="输入规范漏洞编号，例如 42"
                disabled={submitting}
              />
              <FieldDescription className="text-xs">
                关联后将在侧边栏展示指向该规范漏洞的跳转链接，并自动阻止循环引用。
              </FieldDescription>
              {duplicateError ? <FieldError className="text-xs">{duplicateError}</FieldError> : null}
            </Field>
          ) : null}

          {targetStatus === "risk_accepted" ? (
            <Field className="gap-1.5">
              <FieldLabel htmlFor="triage-risk-until">风险接受截止日期（可选）</FieldLabel>
              <Input
                id="triage-risk-until"
                type="date"
                value={riskUntil}
                onChange={(e) => setRiskUntil(e.target.value)}
                disabled={submitting}
              />
              <FieldDescription className="text-xs">到期后便于安全团队重新评估是否继续接受风险。</FieldDescription>
            </Field>
          ) : null}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={submitting}>
            取消
          </Button>
          <Button type="button" onClick={() => void handleConfirm()} disabled={submitting}>
            {submitting ? "保存中…" : `确认改为「${statusLabel}」`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
