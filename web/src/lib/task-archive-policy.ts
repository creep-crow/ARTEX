export type TaskArchivePolicyState =
  | { status: "loading" }
  | { status: "ready"; includeLLMRecords: boolean }
  | { status: "error"; message: string };

export const TASK_ARCHIVE_POLICY_ERROR_FALLBACK = "未能读取当前归档策略，无法确认是否会清理在线 LLM 记录，请重试。";

export function canConfirmTaskArchive(state: TaskArchivePolicyState, pending: boolean): boolean {
  return !pending && state.status === "ready";
}

export function confirmedIncludeLLMRecords(state: TaskArchivePolicyState): boolean | null {
  return state.status === "ready" ? state.includeLLMRecords : null;
}

export async function loadTaskArchivePolicy(
  fetchSettings: () => Promise<{ archive_include_llm_records?: boolean }>,
): Promise<TaskArchivePolicyState> {
  try {
    const settings = await fetchSettings();
    return {
      status: "ready",
      includeLLMRecords: Boolean(settings.archive_include_llm_records),
    };
  } catch (error) {
    const detail = error instanceof Error ? error.message.trim() : "";
    return {
      status: "error",
      message: detail ? `${TASK_ARCHIVE_POLICY_ERROR_FALLBACK}（${detail}）` : TASK_ARCHIVE_POLICY_ERROR_FALLBACK,
    };
  }
}
