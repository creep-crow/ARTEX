"use client";

import * as React from "react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";

export function TaskArchiveConfirmDialog({
  title,
  trigger,
  onConfirm,
}: {
  title: string;
  trigger: React.ReactNode;
  onConfirm: () => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const [loadingPolicy, setLoadingPolicy] = React.useState(false);
  const [includeLLMRecords, setIncludeLLMRecords] = React.useState(false);
  const [policyLoadFailed, setPolicyLoadFailed] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoadingPolicy(true);
    setPolicyLoadFailed(false);
    api
      .settings()
      .then((settings) => {
        if (cancelled) return;
        setIncludeLLMRecords(Boolean(settings.archive_include_llm_records));
      })
      .catch(() => {
        if (cancelled) return;
        setIncludeLLMRecords(false);
        setPolicyLoadFailed(true);
      })
      .finally(() => {
        if (!cancelled) setLoadingPolicy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  let policyNotice: React.ReactNode;
  if (loadingPolicy) {
    policyNotice = (
      <p className="flex items-center gap-1.5 text-xs">
        <Spinner className="size-3.5" />
        正在读取当前归档策略…
      </p>
    );
  } else if (includeLLMRecords) {
    policyNotice = (
      <p className="rounded-md border bg-muted/40 px-2.5 py-2 text-foreground/90 text-xs">
        当前设置已启用 LLM 历史归档：任务关联的 LLM
        请求/响应记录（llm_records）将在脱敏后打包进归档，归档提交后会清理在线副本；脱敏前的原始敏感内容不可从归档包恢复。
      </p>
    );
  } else {
    policyNotice = (
      <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-foreground/90 text-xs">
        当前设置默认排除 LLM 请求/响应记录（llm_records）：归档包不包含这些记录，无法从归档包中恢复；在线数据库中的 LLM
        记录将继续保留（不会被本次归档删除），如需清理请前往 LLM 记录页或配置保留策略。
        {policyLoadFailed ? "（未能读取归档策略，已按默认策略提示。）" : ""}
      </p>
    );
  }

  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-muted-foreground text-sm [overflow-wrap:anywhere]">
              <p>
                归档会停止任务调度，将任务图谱、关联记录、工作文件以及独占资产和流量压缩到本地冷存储。归档完成后可在任务列表的“已归档”页还原。
              </p>
              {policyNotice}
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>取消</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending || loadingPolicy}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            确认归档
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
