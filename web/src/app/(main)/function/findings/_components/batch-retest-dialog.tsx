"use client";

import * as React from "react";

import { RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BatchFindingRetestResponse } from "@/lib/types";

interface BatchRetestDialogProps {
  findingIds: string[];
  onClose: () => void;
  onCompleted: (result: BatchFindingRetestResponse) => void;
}

export function BatchRetestDialog({ findingIds, onClose, onCompleted }: BatchRetestDialogProps) {
  const notesId = React.useId();
  const [notes, setNotes] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  async function submit() {
    if (submitLock.current || findingIds.length === 0) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      const result = await api.batchStartFindingRetests(findingIds, notes.trim());
      onCompleted(result);
      onClose();
      if (result.started > 0 && result.skipped > 0) {
        toast.success(`已启动 ${result.started} 条复测，跳过 ${result.skipped} 条（已有进行中的复测）`);
      } else if (result.started > 0) {
        toast.success(`已启动 ${result.started} 条漏洞复测`);
      } else if (result.skipped > 0) {
        toast.info(`所选 ${result.skipped} 条漏洞均已有进行中的复测，未重复创建`);
      } else {
        toast.info("未找到可复测的漏洞");
      }
    } catch (e) {
      toast.error(`批量发起复测失败：${(e as Error).message}`);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>批量复测 {findingIds.length} 条漏洞</DialogTitle>
          <DialogDescription>
            复测 Agent
            将为每条选中的漏洞创建独立验证会话；已有进行中复测的漏洞会自动跳过。复测确认修复后，对应漏洞状态将自动改为「已修复」。
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={notesId}>共享补充说明（可选）</FieldLabel>
            <Textarea
              id={notesId}
              value={notes}
              maxLength={4000}
              rows={4}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="例如：已部署补丁版本 v2.3，请使用原测试账号验证修复是否生效。"
            />
            <FieldDescription className="flex justify-between gap-3">
              <span>该说明会附加到本次启动的所有复测会话中。</span>
              <span className="shrink-0 tabular-nums">{notes.length} / 4000</span>
            </FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            取消
          </Button>
          <Button disabled={submitting || findingIds.length === 0} onClick={() => void submit()}>
            {submitting ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon data-icon="inline-start" />}
            {submitting ? "正在启动…" : `开始复测（${findingIds.length}）`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
