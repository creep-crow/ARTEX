"use client";

import { BotIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { formatRoleLabel } from "@/lib/auth";
import { formatTimestamp } from "@/lib/format";
import {
  approvalStatusLabel,
  EMPTY_APPROVAL_REASON,
  resolutionTypeLabel,
  resolveRuleRevocationInfo,
} from "@/lib/intercept-audit";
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
  row: Pick<
    InterceptApprovalRow,
    | "decision_source"
    | "rule_id"
    | "rule_name"
    | "reason"
    | "rationale"
    | "rule_status"
    | "rule_revoked_at"
    | "rule_revoked_by"
    | "rule_revocation_reason"
  >;
  showReason?: boolean;
  className?: string;
}) {
  const reason = row.reason?.replace(/^\[模型\]\s*/, "");
  const ruleRevocation = resolveRuleRevocationInfo(row);
  return (
    <div className={cn("flex min-w-0 flex-col gap-1", className)}>
      {approvalSource(row) === "model" ? (
        <Badge variant="outline" className="w-fit">
          <BotIcon />
          模型判定
        </Badge>
      ) : (
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="truncate" title={row.rule_name || "规则未记录或已删除"}>
            {row.rule_name || "规则未记录或已删除"}
          </span>
          {ruleRevocation.revoked ? (
            <Badge
              variant="outline"
              className="shrink-0 border-destructive text-[11px] text-destructive"
              title={
                ruleRevocation.revokedBy
                  ? `关联规则已由 ${ruleRevocation.revokedBy} 撤销（原审批裁决保持不变）`
                  : "关联规则已撤销（原审批裁决保持不变）"
              }
            >
              规则已撤销
            </Badge>
          ) : null}
        </div>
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
  const roleLabel = showRole && decidedByRole ? formatRoleLabel(decidedByRole) : "";
  if (!decidedBy && !roleLabel) return null;
  let title = roleLabel;
  if (decidedBy) {
    title = roleLabel ? `${decidedBy} (${roleLabel})` : decidedBy;
  }
  return (
    <span
      className={cn(
        "inline-flex max-w-full flex-wrap items-center gap-1 truncate font-mono text-[11px] text-muted-foreground",
        className,
      )}
      title={title}
    >
      {decidedBy ? <span className="truncate">{decidedBy}</span> : null}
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
      <span>申请 {formatApprovalTimestamp(createdAt)}</span>
      {decidedAt ? <span>决定 {formatApprovalTimestamp(decidedAt)}</span> : null}
    </span>
  );
}
