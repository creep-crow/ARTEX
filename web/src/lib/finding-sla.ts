import type { FindingSLAPolicy, FindingSLAState, FindingStatus, Severity } from "./types";

export const DEFAULT_FINDING_SLA_POLICY: FindingSLAPolicy = {
  critical: 7,
  high: 30,
  medium: 90,
  low: 120,
};

export const UNASSIGNED_ASSIGNEE = "__unassigned__";

export const RATIONALE_REQUIRED_STATUSES: ReadonlySet<FindingStatus> = new Set([
  "false_positive",
  "risk_accepted",
  "duplicate",
]);

export function isOpenFindingStatus(status: string): boolean {
  return status === "" || status === "pending" || status === "in_progress" || status === "confirmed";
}

export function slaPolicyDaysForSeverity(severity: Severity, policy?: FindingSLAPolicy | null): number {
  const effective = policy ?? DEFAULT_FINDING_SLA_POLICY;
  switch (severity) {
    case "critical":
      return effective.critical;
    case "high":
      return effective.high;
    case "medium":
      return effective.medium;
    case "low":
      return effective.low;
    default:
      return effective.medium;
  }
}

export interface FindingSLASummary {
  state: FindingSLAState;
  label: string;
  shortLabel: string;
  dueDateLabel: string;
  daysDelta: number | null;
}

export function formatShortMonthDay(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return `${date.getMonth() + 1}月${date.getDate()}日`;
}

export function formatDateInputValue(iso?: string): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

export function computeFindingSLASummary(status: string, slaDueAt?: string, now: Date = new Date()): FindingSLASummary {
  if (!isOpenFindingStatus(status)) {
    return {
      state: "closed",
      label: "已关闭",
      shortLabel: "已关闭",
      dueDateLabel: slaDueAt ? formatShortMonthDay(slaDueAt) : "",
      daysDelta: null,
    };
  }
  if (!slaDueAt) {
    return {
      state: "none",
      label: "未设置 SLA",
      shortLabel: "—",
      dueDateLabel: "",
      daysDelta: null,
    };
  }
  const due = new Date(slaDueAt);
  if (Number.isNaN(due.getTime())) {
    return {
      state: "none",
      label: "未设置 SLA",
      shortLabel: "—",
      dueDateLabel: "",
      daysDelta: null,
    };
  }
  const diffMs = due.getTime() - now.getTime();
  const dueDateLabel = formatShortMonthDay(slaDueAt);
  if (diffMs < 0) {
    const overdueDays = Math.max(1, Math.ceil(Math.abs(diffMs) / (24 * 60 * 60 * 1000)));
    return {
      state: "overdue",
      label: `已逾期 ${overdueDays} 天（截止 ${dueDateLabel}）`,
      shortLabel: `逾期 ${overdueDays} 天`,
      dueDateLabel,
      daysDelta: -overdueDays,
    };
  }
  const remainingDays = Math.max(0, Math.ceil(diffMs / (24 * 60 * 60 * 1000)));
  if (remainingDays <= 3) {
    return {
      state: "due_soon",
      label:
        remainingDays === 0 ? `今日到期（截止 ${dueDateLabel}）` : `剩余 ${remainingDays} 天（截止 ${dueDateLabel}）`,
      shortLabel: remainingDays === 0 ? "今日到期" : `剩 ${remainingDays} 天`,
      dueDateLabel,
      daysDelta: remainingDays,
    };
  }
  return {
    state: "on_track",
    label: `剩余 ${remainingDays} 天（截止 ${dueDateLabel}）`,
    shortLabel: `剩 ${remainingDays} 天`,
    dueDateLabel,
    daysDelta: remainingDays,
  };
}

export function assigneeInitials(name?: string, username?: string): string {
  const candidate = name?.trim() ? name.trim() : (username?.trim() ?? "");
  if (!candidate) return "?";
  const parts = candidate.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0] ?? ""}${parts[1][0] ?? ""}`.toUpperCase();
  }
  return candidate.slice(0, 2).toUpperCase();
}

export function roleDisplayLabel(role?: string): string {
  switch (role) {
    case "admin":
      return "管理员";
    case "operator":
      return "运维";
    case "reviewer":
      return "审计";
    default:
      return role?.trim() ? role : "成员";
  }
}
