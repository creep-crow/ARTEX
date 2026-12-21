import type { AssetInterceptRuleInput, ChatAttachment, ProxyRewriteRuleInput } from "@/lib/types";

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
export const UPLOAD_MARKER = "【上传文件（绝对路径）】";

export const DEFAULT_PLAN_HEARTBEAT_MINUTES = 10;

export interface CreateTaskFieldErrors {
  description?: string;
  goal?: string;
}

export function validateCreateTaskFields(fields: { description: string; goal: string }): CreateTaskFieldErrors {
  const errors: CreateTaskFieldErrors = {};
  if (!fields.description.trim()) {
    errors.description = "请填写任务描述";
  }
  if (!fields.goal.trim()) {
    errors.goal = "请填写测试目标";
  }
  return errors;
}

export function appendTaskUploads(desc: string, atts: ChatAttachment[], formatSize: (bytes: number) => string): string {
  const bullets = atts.map((a) => `- ${a.abs ?? a.path}（${formatSize(a.size)}）`).join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} 测试引擎将按路径自动读取以下附件：\n${bullets}\n`;
}

export function isCurrentDraftSession(activeSession: number, requestSession: number): boolean {
  return activeSession === requestSession;
}

export function countScopeSafetyOverrides(params: {
  companyIDs: readonly number[];
  sourceTaskIDs: readonly string[];
  interceptRules: readonly Pick<AssetInterceptRuleInput, "pattern">[];
  rewriteRules: readonly Pick<ProxyRewriteRuleInput, "scope_pattern">[];
}): number {
  const activeInterceptCount = params.interceptRules.filter((r) => r.pattern.trim() !== "").length;
  const activeRewriteCount = params.rewriteRules.filter((r) => r.scope_pattern.trim() !== "").length;
  return params.companyIDs.length + params.sourceTaskIDs.length + activeInterceptCount + activeRewriteCount;
}

export function countExecutionModelOverrides(params: {
  llmProfileIDs: readonly string[];
  timeoutMin: string;
  heartbeatMin: string;
  seedFirstIntent: boolean;
  coverageEnabled: boolean;
}): number {
  let count = params.llmProfileIDs.length;
  const timeoutVal = Number(params.timeoutMin);
  if (params.timeoutMin.trim() !== "" && Number.isFinite(timeoutVal) && timeoutVal > 0) {
    count += 1;
  }
  const heartbeatVal = Number(params.heartbeatMin);
  if (
    params.heartbeatMin.trim() !== "" &&
    Number.isFinite(heartbeatVal) &&
    heartbeatVal > 0 &&
    heartbeatVal !== DEFAULT_PLAN_HEARTBEAT_MINUTES
  ) {
    count += 1;
  }
  if (params.seedFirstIntent) {
    count += 1;
  }
  if (!params.coverageEnabled) {
    count += 1;
  }
  return count;
}
