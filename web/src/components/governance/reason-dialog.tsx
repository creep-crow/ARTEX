"use client";

import * as React from "react";

import { AlertTriangleIcon, ShieldAlertIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

export interface ChangeReasonDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  warning?: string;
  confirmLabel?: string;
  destructive?: boolean;
  placeholder?: string;
  submitting?: boolean;
  onConfirm: (reason: string) => Promise<void> | void;
}

export function ChangeReasonDialog({
  open,
  onOpenChange,
  title,
  description,
  warning,
  confirmLabel = "确认提交",
  destructive = false,
  placeholder = "请填写本次策略变更的原因（将永久写入不可变审计日志）",
  submitting = false,
  onConfirm,
}: ChangeReasonDialogProps) {
  const [reason, setReason] = React.useState("");

  React.useEffect(() => {
    if (open) setReason("");
  }, [open]);

  const trimmed = reason.trim();

  async function handleSubmit() {
    if (!trimmed || submitting) return;
    await onConfirm(trimmed);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {destructive ? (
              <AlertTriangleIcon className="h-4 w-4 text-destructive shrink-0" />
            ) : (
              <ShieldAlertIcon className="h-4 w-4 text-amber-600 shrink-0" />
            )}
            <span>{title}</span>
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed">{description}</DialogDescription>
        </DialogHeader>

        {warning && (
          <div className="rounded-md border border-amber-400/60 bg-amber-50/60 px-3 py-2 text-xs text-amber-800 dark:border-amber-700/60 dark:bg-amber-950/30 dark:text-amber-200">
            {warning}
          </div>
        )}

        <div className="space-y-1.5">
          <Label htmlFor="governance-change-reason" className="text-xs font-medium">
            变更原因 <span className="text-destructive">*</span>
          </Label>
          <Textarea
            id="governance-change-reason"
            rows={3}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={placeholder}
            className="resize-none text-sm"
            autoFocus
          />
          <p className="text-[11px] text-muted-foreground">
            此原因将与操作者身份、变更前后快照一同原子写入只读策略审计日志。
          </p>
        </div>

        <DialogFooter className="gap-2 sm:gap-2">
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)} disabled={submitting}>
            取消
          </Button>
          <Button
            size="sm"
            variant={destructive ? "destructive" : "default"}
            onClick={() => void handleSubmit()}
            disabled={!trimmed || submitting}
          >
            {submitting ? "提交中…" : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
