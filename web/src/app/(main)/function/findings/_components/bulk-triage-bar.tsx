"use client";

import * as React from "react";

import { DownloadIcon, EyeOffIcon, Trash2Icon, UserCheckIcon, XIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { statusMeta } from "@/lib/status";
import type { FindingStatus } from "@/lib/types";

import { FINDING_STATUSES } from "./findings-table";

export const MAX_BULK_MUTATION_SIZE = 200;

interface BulkTriageBarProps {
  selectedCount: number;
  hiddenCount: number;
  updatingStatus: boolean;
  deleting: boolean;
  onStatusChange: (status: FindingStatus) => void;
  onAssign: () => void;
  onExport: () => void;
  onDelete: () => void;
  onClear: () => void;
}

export function BulkTriageBar({
  selectedCount,
  hiddenCount,
  updatingStatus,
  deleting,
  onStatusChange,
  onAssign,
  onExport,
  onDelete,
  onClear,
}: BulkTriageBarProps) {
  const [selectKey, setSelectKey] = React.useState(0);
  const busy = updatingStatus || deleting;

  if (selectedCount <= 0) return null;

  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-5 z-40 flex justify-center px-4">
      <section
        aria-label="批量处置操作栏"
        className="pointer-events-auto flex w-fit max-w-full flex-wrap items-center gap-2 rounded-xl border bg-background/95 px-3.5 py-2.5 shadow-lg backdrop-blur supports-[backdrop-filter]:bg-background/85"
      >
        <span className="text-sm font-medium tabular-nums">已选 {selectedCount} 条</span>
        {hiddenCount > 0 && (
          <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-700 tabular-nums dark:text-amber-300">
            <EyeOffIcon className="size-3.5" aria-hidden="true" />含 {hiddenCount} 条当前不可见
          </span>
        )}
        <span className="h-4 w-px bg-border" aria-hidden="true" />

        <Select
          key={selectKey}
          disabled={busy}
          onValueChange={(value) => {
            setSelectKey((k) => k + 1);
            onStatusChange(value as FindingStatus);
          }}
        >
          <SelectTrigger size="sm" className="w-36" aria-label="批量修改状态">
            {updatingStatus ? (
              <span className="inline-flex items-center gap-1.5">
                <Spinner className="size-3.5" />
                更新中…
              </span>
            ) : (
              <SelectValue placeholder="批量修改状态" />
            )}
          </SelectTrigger>
          <SelectContent>
            {FINDING_STATUSES.map((st) => (
              <SelectItem key={st} value={st}>
                {statusMeta("finding", st).label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Button size="sm" variant="outline" disabled={busy} onClick={onAssign}>
          <UserCheckIcon />
          批量指派 / SLA
        </Button>

        <Button size="sm" variant="outline" disabled={busy} onClick={onExport}>
          <DownloadIcon />
          导出
        </Button>

        <Button size="sm" variant="destructive" disabled={busy} onClick={onDelete}>
          {deleting ? <Spinner data-icon="inline-start" /> : <Trash2Icon />}
          删除
        </Button>

        <span className="h-4 w-px bg-border" aria-hidden="true" />

        <Button size="sm" variant="ghost" disabled={busy} onClick={onClear}>
          <XIcon />
          取消选择
        </Button>
      </section>
    </div>
  );
}
