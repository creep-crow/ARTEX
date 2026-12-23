import type { AssetImportFormat, AssetImportResponse } from "./types";

export type AssetImportSourceMode = "file" | "paste" | "url";

export interface AssetImportFileIdentity {
  name: string;
  size: number;
  lastModified: number;
}

export interface AssetImportInputSnapshot {
  sourceMode: AssetImportSourceMode;
  file: AssetImportFileIdentity | null;
  pasteText: string;
  remoteUrl: string;
  baseUrl: string;
  companyId: string;
  format: AssetImportFormat;
}

export interface ChangedImportFields {
  sourceMode: boolean;
  file: boolean;
  pasteText: boolean;
  remoteUrl: boolean;
  baseUrl: boolean;
  companyId: boolean;
  format: boolean;
}

export function toAssetImportFileIdentity(
  file: Pick<File, "name" | "size" | "lastModified"> | null | undefined,
): AssetImportFileIdentity | null {
  if (!file) {
    return null;
  }
  return {
    name: file.name,
    size: file.size,
    lastModified: file.lastModified,
  };
}

/**
 * Computes a deterministic fingerprint across sourceMode, the active source payload
 * (file identity, raw pasteText, or trimmed remoteUrl), trimmed baseUrl, companyId, and format.
 */
export function computeAssetImportFingerprint(input: AssetImportInputSnapshot): string {
  let activePayload: AssetImportFileIdentity | string | null;
  if (input.sourceMode === "file") {
    activePayload = input.file
      ? {
          name: input.file.name,
          size: input.file.size,
          lastModified: input.file.lastModified,
        }
      : null;
  } else if (input.sourceMode === "paste") {
    activePayload = input.pasteText;
  } else {
    activePayload = input.remoteUrl.trim();
  }

  return JSON.stringify([input.sourceMode, activePayload, input.baseUrl.trim(), input.companyId, input.format]);
}

/**
 * Returns true when a dry-run preview exists and no longer matches the current form inputs.
 * Completed commits (`dry_run: false`) are never considered stale dry-run previews.
 */
export function isAssetImportPreviewStale(
  preview: Pick<AssetImportResponse, "dry_run"> | null,
  previewFingerprint: string | null,
  currentFingerprint: string,
): boolean {
  if (!preview?.dry_run) {
    return false;
  }
  return previewFingerprint !== currentFingerprint;
}

/**
 * Returns true only when the current form inputs match an active, non-empty dry-run preview
 * and no parse/commit request is currently in flight.
 */
export function canCommitAssetImport(
  preview: Pick<AssetImportResponse, "dry_run" | "total_assets"> | null,
  previewFingerprint: string | null,
  currentFingerprint: string,
  busy = false,
): boolean {
  if (busy || !preview || !preview.dry_run || preview.total_assets <= 0) {
    return false;
  }
  return !isAssetImportPreviewStale(preview, previewFingerprint, currentFingerprint);
}

function isSameFileIdentity(a: AssetImportFileIdentity | null, b: AssetImportFileIdentity | null): boolean {
  if (a === b) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
  return a.name === b.name && a.size === b.size && a.lastModified === b.lastModified;
}

/**
 * Identifies which specific form fields diverged from the last previewed snapshot
 * so the UI can highlight edited controls while the preview is stale.
 */
export function getChangedImportFields(
  previewSnapshot: AssetImportInputSnapshot | null,
  currentInput: AssetImportInputSnapshot,
): ChangedImportFields {
  if (!previewSnapshot) {
    return {
      sourceMode: false,
      file: false,
      pasteText: false,
      remoteUrl: false,
      baseUrl: false,
      companyId: false,
      format: false,
    };
  }

  const modeChanged = previewSnapshot.sourceMode !== currentInput.sourceMode;
  return {
    sourceMode: modeChanged,
    file:
      currentInput.sourceMode === "file" &&
      (modeChanged || !isSameFileIdentity(previewSnapshot.file, currentInput.file)),
    pasteText:
      currentInput.sourceMode === "paste" && (modeChanged || previewSnapshot.pasteText !== currentInput.pasteText),
    remoteUrl:
      currentInput.sourceMode === "url" &&
      (modeChanged || previewSnapshot.remoteUrl.trim() !== currentInput.remoteUrl.trim()),
    baseUrl: previewSnapshot.baseUrl.trim() !== currentInput.baseUrl.trim(),
    companyId: previewSnapshot.companyId !== currentInput.companyId,
    format: previewSnapshot.format !== currentInput.format,
  };
}
