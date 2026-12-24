import type { InterceptApprovalFilter, InterceptApprovalRow, InterceptDecideResponse } from "./types";

export const MAX_RATIONALE_LENGTH = 1000;
export const REDACTED_PLACEHOLDER = "[REDACTED]";
export const EMPTY_APPROVAL_REASON = "未记录审批理由";

export function containsRedactedPlaceholder(value: unknown): boolean {
  if (typeof value === "string") {
    return value.includes(REDACTED_PLACEHOLDER);
  }
  if (Array.isArray(value)) {
    return value.some((item) => containsRedactedPlaceholder(item));
  }
  if (value && typeof value === "object") {
    return Object.values(value).some((item) => containsRedactedPlaceholder(item));
  }
  return false;
}

export type InterceptCardFetchState = "loading" | "ready" | "error";

export const APPROVAL_STATUS_LABELS: Record<string, string> = {
  pending: "待审批",
  allowed: "已允许",
  denied: "已拒绝",
  timeout: "已超时",
};

export function approvalStatusLabel(status?: string | null): string {
  if (!status) return "";
  return APPROVAL_STATUS_LABELS[status] ?? status;
}

export const RESOLUTION_TYPE_LABELS: Record<string, string> = {
  human_approved: "人工允许",
  human_denied: "人工拒绝",
  auto_allowed: "自动允许",
  auto_denied: "自动拒绝",
  timeout: "审批超时",
  canceled: "已取消",
};

export function resolutionTypeLabel(type?: string | null): string {
  if (!type) return "";
  return RESOLUTION_TYPE_LABELS[type] ?? type;
}

export function canActOnInterceptCard(
  fetchState: InterceptCardFetchState,
  record: Pick<InterceptApprovalRow, "status"> | null | undefined,
  inherited?: boolean,
): boolean {
  return fetchState === "ready" && record?.status === "pending" && !inherited;
}

export function applyInterceptDecisionResponse<T extends InterceptApprovalRow>(
  prev: T,
  decision: "allowed" | "denied",
  rationale: string,
  response?: InterceptDecideResponse | null,
  decidedAt = new Date().toISOString(),
): T {
  const resolutionType = decision === "allowed" ? "human_approved" : "human_denied";
  const resolvedRationale = response?.rationale ?? rationale;
  return {
    ...prev,
    status: decision,
    resolution_type: resolutionType,
    rationale: resolvedRationale,
    decision_justification: response?.decision_justification ?? resolvedRationale,
    decided_by: response?.decided_by || prev.decided_by,
    decided_by_id: response?.decided_by_id || prev.decided_by_id,
    decided_by_email: response?.decided_by_email || prev.decided_by_email,
    decided_by_role: response?.decided_by_role || prev.decided_by_role,
    decided_at: decidedAt,
  };
}

export function validateApprovalRationale(raw: string): {
  valid: boolean;
  trimmed: string;
  length: number;
  error: string;
} {
  const trimmed = raw.trim();
  const length = Array.from(trimmed).length;
  if (length === 0) {
    return { valid: false, trimmed, length, error: "请填写审批理由后再提交" };
  }
  if (length > MAX_RATIONALE_LENGTH) {
    return {
      valid: false,
      trimmed,
      length,
      error: `审批理由长度不能超过 ${MAX_RATIONALE_LENGTH} 个字符`,
    };
  }
  return { valid: true, trimmed, length, error: "" };
}

export function buildInterceptFilterParams(
  filter: InterceptApprovalFilter,
  extra?: Record<string, string | undefined>,
): URLSearchParams {
  const query = new URLSearchParams();
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined && v !== "") query.set(k, v);
    }
  }
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.resolution_type) query.set("resolution_type", filter.resolution_type);
  if (filter.tool_name?.trim()) query.set("tool_name", filter.tool_name.trim());
  if (filter.decided_by?.trim()) query.set("decided_by", filter.decided_by.trim());
  if (filter.from?.trim()) query.set("from", filter.from.trim());
  if (filter.to?.trim()) query.set("to", filter.to.trim());
  return query;
}

export function localDateTimeToRfc3339(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return undefined;
  return parsed.toISOString();
}

export function sanitizeCsvCell(value: string): string {
  if (!value) return value;
  const first = value[0];
  if (first === "=" || first === "+" || first === "-" || first === "@" || first === "\t" || first === "\r") {
    return `'${value}`;
  }
  const trimmed = value.replace(/^[ \t\r\n]+/, "");
  if (trimmed && ["=", "+", "-", "@"].includes(trimmed[0])) {
    return `'${value}`;
  }
  return value;
}
