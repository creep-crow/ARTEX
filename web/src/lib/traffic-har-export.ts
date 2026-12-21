export const MAX_HAR_ENTRY_COUNT_PARSE_BYTES = 4 * 1024 * 1024;

export interface HarExportResult {
  exportedCount: number | null;
  filename: string;
}

export function normalizeHarExportIds(ids: readonly string[]): string[] {
  const seen = new Set<string>();
  const clean: string[] = [];
  for (const raw of ids) {
    const id = raw.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    clean.push(id);
  }
  return clean;
}

export function extractHarEntryCountFromPayload(payload: unknown): number | null {
  if (!payload || typeof payload !== "object") return null;
  const log = (payload as { log?: unknown }).log;
  if (!log || typeof log !== "object") return null;
  const entries = (log as { entries?: unknown }).entries;
  return Array.isArray(entries) ? entries.length : null;
}

export async function extractHarEntryCountFromBlob(
  blob: Pick<Blob, "size" | "text">,
  maxBytes = MAX_HAR_ENTRY_COUNT_PARSE_BYTES,
): Promise<number | null> {
  if (blob.size <= 0 || blob.size > maxBytes) return null;
  try {
    const parsed: unknown = JSON.parse(await blob.text());
    return extractHarEntryCountFromPayload(parsed);
  } catch {
    return null;
  }
}

export function formatHarExportSuccessMessage(requestedCount: number, exportedCount?: number | null): string {
  if (typeof exportedCount === "number" && Number.isInteger(exportedCount) && exportedCount >= 0) {
    if (exportedCount === 0) {
      return "已生成脱敏 HAR 文件，但未包含可导出的流量记录";
    }
    if (requestedCount > exportedCount) {
      const skipped = requestedCount - exportedCount;
      return `已导出 ${exportedCount} 条脱敏流量为 HAR（另有 ${skipped} 条缺失未导出）`;
    }
    return `已导出 ${exportedCount} 条脱敏流量为 HAR`;
  }
  return "已导出脱敏流量为 HAR";
}

export async function executeHarExport(
  ids: readonly string[],
  deps: {
    exportHar: (ids: string[]) => Promise<HarExportResult | void>;
    onSuccess: (message: string) => void;
    onError: (message: string) => void;
  },
): Promise<boolean> {
  const cleanIds = normalizeHarExportIds(ids);
  if (cleanIds.length === 0) return false;
  try {
    const result = await deps.exportHar(cleanIds);
    const exportedCount =
      result && typeof result === "object" && "exportedCount" in result ? result.exportedCount : null;
    deps.onSuccess(formatHarExportSuccessMessage(cleanIds.length, exportedCount));
    return true;
  } catch (e) {
    deps.onError(e instanceof Error && e.message ? e.message : "导出 HAR 失败");
    return false;
  }
}
