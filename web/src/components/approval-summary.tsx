"use client";

import { BotIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { formatTimestamp } from "@/lib/format";
import { approvalStatusLabel, EMPTY_APPROVAL_REASON, resolutionTypeLabel } from "@/lib/intercept-audit";
import type { InterceptApprovalRow } from "@/lib/types";
import { cn } from "@/lib/utils";

export function approvalSource(row: Pick<InterceptApprovalRow, "decision_source" | "rule_id" | "reason">): string {
  if (row.decision_source) return row.decision_source;
  if (row.rule_id) return "rule";
  return row.reason?.startsWith("[模型]") ? "model" : "unknown";
}

export function formatApprovalTimestamp(value?: string | null): string {
  return formatTimestamp(value, { style: "audit-tz", emptyFallback: "—" });
}

export function StatusBadge({ status }: { status: string }) {
  let variant: "default" | "destructive" | "secondary" | "outline" = "outline";
  if (status === "allowed") variant = "default";
  if (status === "denied") variant = "destructive";
  if (status === "pending") variant = "secondary";
  return <Badge variant={variant}>{approvalStatusLabel(status)}</Badge>;
}

export function ResolutionBadge({ type }: { type?: string | null }) {
  const label = resolutionTypeLabel(type);
  if (!label) return null;
  const variant: "default" | "destructive" | "secondary" | "outline" =
    type === "human_approved" || type === "human_denied" ? "secondary" : "outline";
  return (
    <Badge variant={variant} className="text-[11px]">
      {label}
    </Badge>
  );
}

export function MatchCell({
  row,
  showReason = true,
  className,
}: {
  row: Pick<InterceptApprovalRow, "decision_source" | "rule_id" | "rule_name" | "reason" | "rationale">;
  showReason?: boolean;
  className?: string;
}) {
  const reason = row.reason?.replace(/^\[模型\]\s*/, "");
  return (
    <div className={cn("flex min-w-0 flex-col gap-1", className)}>
      {approvalSource(row) === "model" ? (
        <Badge variant="outline" className="w-fit">
          <BotIcon />
          模型判定
        </Badge>
      ) : (
        <span className="truncate" title={row.rule_name || "规则未记录或已删除"}>
          {row.rule_name || "规则未记录或已删除"}
        </span>
      )}
      {showReason ? (
        <p className="truncate text-muted-foreground text-xs" title={row.rationale || reason}>
          {row.rationale ? `人工理由：${row.rationale}` : reason || EMPTY_APPROVAL_REASON}
        </p>
      ) : null}
    </div>
  );
}

export function ApprovalReviewerAttribution({
  decidedBy,
  decidedByRole,
  showRole = false,
  className,
}: {
  decidedBy?: string | null;
  decidedByRole?: string | null;
  showRole?: boolean;
  className?: string;
}) {
  if (!decidedBy) return null;
  const roleLabel = showRole && decidedByRole ? decidedByRole : "";
  const title = roleLabel ? `${decidedBy} (${roleLabel})` : decidedBy;
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1 truncate font-mono text-[11px] text-muted-foreground",
        className,
      )}
      title={title}
    >
      <span className="truncate">{decidedBy}</span>
      {roleLabel ? (
        <Badge variant="outline" className="shrink-0 px-1 py-0 font-sans text-[10px] leading-4">
          {roleLabel}
        </Badge>
      ) : null}
    </span>
  );
}

export function ApprovalTimestamps({
  createdAt,
  decidedAt,
  className,
}: {
  createdAt?: string | null;
  decidedAt?: string | null;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground tabular-nums",
        className,
      )}
    >
      <span className="whitespace-nowrap">申请 {formatApprovalTimestamp(createdAt)}</span>
      {decidedAt ? <span className="whitespace-nowrap">决定 {formatApprovalTimestamp(decidedAt)}</span> : null}
    </span>
  );
}
