import type { AssetImportFormat, AssetImportResponse } from "./types";

export type AssetImportSourceMode = "file" | "paste" | "url";

export interface AssetImportFileIdentity {
  name: string;
  size: number;
  lastModified: number;
  selectionId?: number;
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

export interface AssetImportPreviewState {
  preview: AssetImportResponse | null;
  previewFingerprint: string | null;
  previewSnapshot: AssetImportInputSnapshot | null;
  requestSeq: number;
}

export const INITIAL_ASSET_IMPORT_PREVIEW_STATE: AssetImportPreviewState = {
  preview: null,
  previewFingerprint: null,
  previewSnapshot: null,
  requestSeq: 0,
};

const fileObjectIds = new WeakMap<object, number>();
let nextFileObjectId = 1;

function getFileObjectId(file: object): number {
  const existing = fileObjectIds.get(file);
  if (existing !== undefined) {
    return existing;
  }
  const assigned = nextFileObjectId++;
  fileObjectIds.set(file, assigned);
  return assigned;
}

export function toAssetImportFileIdentity(
  file: Pick<File, "name" | "size" | "lastModified"> | null | undefined,
  selectionId?: number,
): AssetImportFileIdentity | null {
  if (!file) {
    return null;
  }
  return {
    name: file.name,
    size: file.size,
    lastModified: file.lastModified,
    selectionId: selectionId ?? getFileObjectId(file),
  };
}

/**
 * Computes a deterministic fingerprint across sourceMode, the active source payload
 * (file identity including selection generation, raw pasteText, or trimmed remoteUrl),
 * trimmed baseUrl, companyId, and format.
 */
export function computeAssetImportFingerprint(input: AssetImportInputSnapshot): string {
  let activePayload:
    | {
        name: string;
        size: number;
        lastModified: number;
        selectionId: number | null;
      }
    | string
    | null;
  if (input.sourceMode === "file") {
    activePayload = input.file
      ? {
          name: input.file.name,
          size: input.file.size,
          lastModified: input.file.lastModified,
          selectionId: input.file.selectionId ?? null,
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
  return (
    a.name === b.name &&
    a.size === b.size &&
    a.lastModified === b.lastModified &&
    (a.selectionId ?? null) === (b.selectionId ?? null)
  );
}

/**
 * Advances the monotonic request sequence before a parse or commit request.
 * For dry-run parses, immediately invalidates any prior preview so a failed replacement
 * cannot leave an earlier file's preview committable.
 */
export function beginAssetImportRequest(
  state: AssetImportPreviewState,
  dryRun: boolean,
): { state: AssetImportPreviewState; requestId: number } {
  const requestId = state.requestSeq + 1;
  if (dryRun) {
    return {
      requestId,
      state: {
        preview: null,
        previewFingerprint: null,
        previewSnapshot: null,
        requestSeq: requestId,
      },
    };
  }
  return {
    requestId,
    state: {
      ...state,
      requestSeq: requestId,
    },
  };
}

/**
 * Applies a completed import response only if it belongs to the latest request.
 */
export function applyAssetImportSuccess(
  state: AssetImportPreviewState,
  requestId: number,
  preview: AssetImportResponse,
  previewFingerprint: string,
  previewSnapshot: AssetImportInputSnapshot,
): { state: AssetImportPreviewState; applied: boolean } {
  if (requestId !== state.requestSeq) {
    return { state, applied: false };
  }
  return {
    applied: true,
    state: {
      ...state,
      preview,
      previewFingerprint,
      previewSnapshot,
    },
  };
}

/**
 * Evaluates a failed import request; ignores failures from superseded requests while
 * preserving the invalidated preview state from beginAssetImportRequest.
 */
export function applyAssetImportFailure(
  state: AssetImportPreviewState,
  requestId: number,
): { state: AssetImportPreviewState; applied: boolean } {
  if (requestId !== state.requestSeq) {
    return { state, applied: false };
  }
  return { state, applied: true };
}

/**
 * Clears the current preview and invalidates any in-flight request.
 */
export function resetAssetImportPreview(state: AssetImportPreviewState): AssetImportPreviewState {
  return {
    preview: null,
    previewFingerprint: null,
    previewSnapshot: null,
    requestSeq: state.requestSeq + 1,
  };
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
