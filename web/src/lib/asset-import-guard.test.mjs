import {
  canCommitAssetImport,
  computeAssetImportFingerprint,
  getChangedImportFields,
  isAssetImportPreviewStale,
  toAssetImportFileIdentity,
} from "./asset-import-guard.ts";
import assert from "node:assert/strict";
import test from "node:test";

function makeInput(overrides = {}) {
  return {
    sourceMode: "paste",
    file: null,
    pasteText: "https://api.acme.com/v1/orders",
    remoteUrl: "",
    baseUrl: "",
    companyId: "none",
    format: "auto",
    ...overrides,
  };
}

function makePreview(overrides = {}) {
  return {
    dry_run: true,
    total_assets: 5,
    ...overrides,
  };
}

test("computeAssetImportFingerprint is deterministic across all three source modes", () => {
  const fileInput = makeInput({
    sourceMode: "file",
    file: toAssetImportFileIdentity({ name: "openapi.yaml", size: 2048, lastModified: 1700000000000 }),
  });
  assert.equal(computeAssetImportFingerprint(fileInput), computeAssetImportFingerprint({ ...fileInput }));

  const pasteInput = makeInput({
    sourceMode: "paste",
    pasteText: "GET https://api.acme.com/v1/orders\nPOST https://api.acme.com/v1/orders",
  });
  assert.equal(computeAssetImportFingerprint(pasteInput), computeAssetImportFingerprint({ ...pasteInput }));

  const urlInput = makeInput({
    sourceMode: "url",
    remoteUrl: "https://api.acme.com/openapi.json",
  });
  assert.equal(computeAssetImportFingerprint(urlInput), computeAssetImportFingerprint({ ...urlInput }));

  assert.notEqual(computeAssetImportFingerprint(fileInput), computeAssetImportFingerprint(pasteInput));
  assert.notEqual(computeAssetImportFingerprint(pasteInput), computeAssetImportFingerprint(urlInput));
  assert.notEqual(computeAssetImportFingerprint(fileInput), computeAssetImportFingerprint(urlInput));
});

test("computeAssetImportFingerprint trims remoteUrl and baseUrl, and preserves exact pasteText", () => {
  const baseUrlTrimmed = computeAssetImportFingerprint(makeInput({ baseUrl: "https://api.acme.com" }));
  const baseUrlPadded = computeAssetImportFingerprint(makeInput({ baseUrl: "  https://api.acme.com  " }));
  assert.equal(baseUrlTrimmed, baseUrlPadded);

  const remoteUrlTrimmed = computeAssetImportFingerprint(
    makeInput({ sourceMode: "url", remoteUrl: "https://api.acme.com/openapi.json" }),
  );
  const remoteUrlPadded = computeAssetImportFingerprint(
    makeInput({ sourceMode: "url", remoteUrl: "  https://api.acme.com/openapi.json\n" }),
  );
  assert.equal(remoteUrlTrimmed, remoteUrlPadded);

  const pasteA = computeAssetImportFingerprint(makeInput({ sourceMode: "paste", pasteText: "https://api.acme.com" }));
  const pasteB = computeAssetImportFingerprint(makeInput({ sourceMode: "paste", pasteText: "https://api.acme.com\n" }));
  assert.notEqual(pasteA, pasteB);
});

test("computeAssetImportFingerprint detects changes to file identity, options, and sourceMode", () => {
  const baseFile = makeInput({
    sourceMode: "file",
    file: { name: "spec.yaml", size: 100, lastModified: 1000 },
    pasteText: "ignored-in-file-mode",
    remoteUrl: "https://ignored.example.com",
  });
  const baseFp = computeAssetImportFingerprint(baseFile);

  // Inactive source payloads do not affect the fingerprint
  assert.equal(
    computeAssetImportFingerprint({ ...baseFile, pasteText: "different", remoteUrl: "https://other.example.com" }),
    baseFp,
  );

  // Any file metadata change invalidates the fingerprint
  assert.notEqual(
    computeAssetImportFingerprint({ ...baseFile, file: { name: "spec2.yaml", size: 100, lastModified: 1000 } }),
    baseFp,
  );
  assert.notEqual(
    computeAssetImportFingerprint({ ...baseFile, file: { name: "spec.yaml", size: 101, lastModified: 1000 } }),
    baseFp,
  );
  assert.notEqual(
    computeAssetImportFingerprint({ ...baseFile, file: { name: "spec.yaml", size: 100, lastModified: 1001 } }),
    baseFp,
  );
  assert.notEqual(computeAssetImportFingerprint({ ...baseFile, file: null }), baseFp);

  // Option changes invalidate the fingerprint
  assert.notEqual(computeAssetImportFingerprint({ ...baseFile, baseUrl: "https://staging.acme.com" }), baseFp);
  assert.notEqual(computeAssetImportFingerprint({ ...baseFile, companyId: "7" }), baseFp);
  assert.notEqual(computeAssetImportFingerprint({ ...baseFile, format: "openapi" }), baseFp);
  assert.notEqual(computeAssetImportFingerprint({ ...baseFile, sourceMode: "paste" }), baseFp);
});

test("stale detection and commit eligibility across edits, reverts, and mode switches", () => {
  const initialInput = makeInput({ baseUrl: "https://api.acme.com" });
  const previewFp = computeAssetImportFingerprint(initialInput);
  const dryRunPreview = makePreview({ dry_run: true, total_assets: 5 });

  // Matching dry-run preview is fresh and committable
  assert.equal(isAssetImportPreviewStale(dryRunPreview, previewFp, previewFp), false);
  assert.equal(canCommitAssetImport(dryRunPreview, previewFp, previewFp, false), true);
  assert.equal(canCommitAssetImport(dryRunPreview, previewFp, previewFp, true), false);

  // Editing baseUrl marks preview stale and disables commit
  const editedFp = computeAssetImportFingerprint(makeInput({ baseUrl: "https://staging-api.acme.com" }));
  assert.equal(isAssetImportPreviewStale(dryRunPreview, previewFp, editedFp), true);
  assert.equal(canCommitAssetImport(dryRunPreview, previewFp, editedFp, false), false);

  // Reverting baseUrl back to exact previewed value restores parity and re-enables commit
  const revertedFp = computeAssetImportFingerprint(makeInput({ baseUrl: "  https://api.acme.com  " }));
  assert.equal(isAssetImportPreviewStale(dryRunPreview, previewFp, revertedFp), false);
  assert.equal(canCommitAssetImport(dryRunPreview, previewFp, revertedFp, false), true);

  // Switching sourceMode marks preview stale and disables commit
  const switchedFp = computeAssetImportFingerprint(
    makeInput({ sourceMode: "url", remoteUrl: "https://api.acme.com/openapi.json", baseUrl: "https://api.acme.com" }),
  );
  assert.equal(isAssetImportPreviewStale(dryRunPreview, previewFp, switchedFp), true);
  assert.equal(canCommitAssetImport(dryRunPreview, previewFp, switchedFp, false), false);
});

test("commit eligibility is disabled when preview is absent, empty, or already committed (dry_run: false)", () => {
  const fp = computeAssetImportFingerprint(makeInput());

  assert.equal(isAssetImportPreviewStale(null, null, fp), false);
  assert.equal(canCommitAssetImport(null, null, fp), false);

  const emptyPreview = makePreview({ dry_run: true, total_assets: 0 });
  assert.equal(isAssetImportPreviewStale(emptyPreview, fp, fp), false);
  assert.equal(canCommitAssetImport(emptyPreview, fp, fp), false);

  const committedPreview = makePreview({ dry_run: false, total_assets: 5 });
  assert.equal(isAssetImportPreviewStale(committedPreview, fp, fp), false);
  assert.equal(canCommitAssetImport(committedPreview, fp, fp), false);

  // Even after editing post-commit, stale dry-run banner stays false and commit stays disabled
  const postCommitEditedFp = computeAssetImportFingerprint(makeInput({ companyId: "42" }));
  assert.equal(isAssetImportPreviewStale(committedPreview, fp, postCommitEditedFp), false);
  assert.equal(canCommitAssetImport(committedPreview, fp, postCommitEditedFp), false);
});

test("getChangedImportFields pinpoints diverged fields for amber highlighting", () => {
  const snapshot = makeInput({
    sourceMode: "paste",
    pasteText: "https://api.acme.com/v1/orders",
    baseUrl: "https://api.acme.com",
    companyId: "none",
    format: "auto",
  });

  const edited = makeInput({
    sourceMode: "paste",
    pasteText: "https://api.acme.com/v1/orders",
    baseUrl: "https://staging-api.acme.com",
    companyId: "none",
    format: "auto",
  });

  assert.deepEqual(getChangedImportFields(snapshot, edited), {
    sourceMode: false,
    file: false,
    pasteText: false,
    remoteUrl: false,
    baseUrl: true,
    companyId: false,
    format: false,
  });

  const modeSwitched = makeInput({
    sourceMode: "url",
    remoteUrl: "https://api.acme.com/openapi.json",
    baseUrl: "https://api.acme.com",
    companyId: "none",
    format: "auto",
  });

  assert.deepEqual(getChangedImportFields(snapshot, modeSwitched), {
    sourceMode: true,
    file: false,
    pasteText: false,
    remoteUrl: true,
    baseUrl: false,
    companyId: false,
    format: false,
  });
});
