"use client";

import * as React from "react";

import { CheckIcon, ShieldAlertIcon, XIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { MAX_RATIONALE_LENGTH, validateApprovalRationale } from "@/lib/intercept-audit";

export interface ApprovalDecisionDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  decision: "allowed" | "denied";
  approvalId: number;
  toolName: string;
  toolInput?: Record<string, unknown> | null;
  reason?: string;
  busy?: boolean;
  onConfirm: (rationale: string) => Promise<void> | void;
}

export function ApprovalDecisionDialog({
  open,
  onOpenChange,
  decision,
  approvalId,
  toolName,
  toolInput,
  reason,
  busy = false,
  onConfirm,
}: ApprovalDecisionDialogProps) {
  const [rationale, setRationale] = React.useState("");
  const [touched, setTouched] = React.useState(false);
  const inputId = React.useId();

  React.useEffect(() => {
    if (open) {
      setRationale("");
      setTouched(false);
    }
  }, [open]);

  const isBusy = Boolean(busy);
  const check = validateApprovalRationale(rationale);
  const isAllow = decision === "allowed";
  const formattedInput = React.useMemo(() => {
    if (!toolInput || Object.keys(toolInput).length === 0) return "{}";
    try {
      return JSON.stringify(toolInput, null, 2);
    } catch {
      return String(toolInput);
    }
  }, [toolInput]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (!check.valid || isBusy) return;
    await onConfirm(check.trimmed);
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (!isBusy ? onOpenChange(next) : undefined)}>
      <DialogContent className="sm:max-w-lg" onClick={(e) => e.stopPropagation()}>
        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlertIcon className="size-4 text-amber-500" />
              <span>{isAllow ? "确认允许工具执行" : "确认拒绝工具执行"}</span>
              <Badge variant={isAllow ? "default" : "destructive"}>{isAllow ? "允许" : "拒绝"}</Badge>
            </DialogTitle>
            <DialogDescription>
              审批 #{approvalId} · 工具 <code className="font-mono text-foreground">{toolName}</code>
              。请核对以下参数并填写审批理由，该理由将记入审计日志。
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-2">
            <span className="font-medium text-muted-foreground text-xs">工具调用参数</span>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5 [overflow-wrap:anywhere]">
              {formattedInput}
            </pre>
            {reason ? (
              <p className="text-muted-foreground text-xs">
                触发说明：<span className="text-foreground">{reason.replace(/^\[模型\]\s*/, "")}</span>
              </p>
            ) : null}
          </div>

          <Field>
            <div className="flex items-center justify-between gap-2">
              <FieldLabel htmlFor={inputId}>审批理由（必填）</FieldLabel>
              <span
                className={
                  check.length > MAX_RATIONALE_LENGTH ? "text-destructive text-xs" : "text-muted-foreground text-xs"
                }
              >
                {check.length} / {MAX_RATIONALE_LENGTH}
              </span>
            </div>
            <Textarea
              id={inputId}
              rows={3}
              value={rationale}
              disabled={isBusy}
              placeholder={
                isAllow ? "例如：已核对命令为只读检查，允许在当前维护窗口执行" : "例如：命令涉及高风险变更，拒绝执行"
              }
              onChange={(e) => setRationale(e.target.value)}
              onBlur={() => setTouched(true)}
              aria-invalid={touched && !check.valid}
            />
            {touched && !check.valid ? <p className="text-destructive text-xs">{check.error}</p> : null}
          </Field>

          <DialogFooter>
            <Button type="button" variant="outline" disabled={isBusy} onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button type="submit" variant={isAllow ? "default" : "destructive"} disabled={isBusy || !check.valid}>
              {isAllow ? <CheckIcon data-icon="inline-start" /> : <XIcon data-icon="inline-start" />}
              {isBusy ? "提交中…" : isAllow ? "确认允许" : "确认拒绝"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
