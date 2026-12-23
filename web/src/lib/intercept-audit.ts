import type { InterceptApprovalFilter } from "./types";

export const MAX_RATIONALE_LENGTH = 1000;
export const REDACTED_PLACEHOLDER = "[REDACTED]";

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
