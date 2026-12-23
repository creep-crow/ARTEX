import {
  applyAssetImportFailure,
  applyAssetImportSuccess,
  beginAssetImportRequest,
  canCommitAssetImport,
  computeAssetImportFingerprint,
  getChangedImportFields,
  INITIAL_ASSET_IMPORT_PREVIEW_STATE,
  isAssetImportPreviewStale,
  resetAssetImportPreview,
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

test("distinct File objects with identical name, size, and lastModified produce distinct fingerprints", () => {
  const fileA = new File(["aaaa"], "spec.yaml", { lastModified: 1700000000000 });
  const fileB = new File(["bbbb"], "spec.yaml", { lastModified: 1700000000000 });

  assert.equal(fileA.name, fileB.name);
  assert.equal(fileA.size, fileB.size);
  assert.equal(fileA.lastModified, fileB.lastModified);

  const inputA1 = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileA) });
  const inputA2 = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileA) });
  const inputB = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileB) });

  // Same File instance is deterministic; distinct File instance with identical metadata diverges
  assert.equal(computeAssetImportFingerprint(inputA1), computeAssetImportFingerprint(inputA2));
  assert.notEqual(computeAssetImportFingerprint(inputA1), computeAssetImportFingerprint(inputB));
  assert.equal(getChangedImportFields(inputA1, inputB).file, true);

  // Explicit selection generation also distinguishes selections even for identical metadata
  const gen1 = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileA, 1) });
  const gen2 = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileB, 2) });
  assert.notEqual(computeAssetImportFingerprint(gen1), computeAssetImportFingerprint(gen2));
  assert.equal(getChangedImportFields(gen1, gen2).file, true);
});

test("failed file replacement invalidates A's preview before parse and keeps commit disabled", () => {
  const fileA = new File(["aaaa"], "spec.yaml", { lastModified: 1700000000000 });
  const fileB = new File(["bbbb"], "spec.yaml", { lastModified: 1700000000000 });

  const inputA = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileA, 1) });
  const fpA = computeAssetImportFingerprint(inputA);
  const previewA = makePreview({ dry_run: true, total_assets: 3 });

  // 1. Preview A succeeds
  let state = INITIAL_ASSET_IMPORT_PREVIEW_STATE;
  const reqA = beginAssetImportRequest(state, true);
  state = reqA.state;
  const appliedA = applyAssetImportSuccess(state, reqA.requestId, previewA, fpA, inputA);
  assert.equal(appliedA.applied, true);
  state = appliedA.state;
  assert.equal(canCommitAssetImport(state.preview, state.previewFingerprint, fpA, false), true);

  // 2. Replace with B (same name, size, lastModified, different contents); dry-run starts and invalidates A
  const inputB = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileB, 2) });
  const fpB = computeAssetImportFingerprint(inputB);
  assert.notEqual(fpA, fpB);

  const reqB = beginAssetImportRequest(state, true);
  state = reqB.state;
  assert.equal(state.preview, null);
  assert.equal(state.previewFingerprint, null);
  assert.equal(state.previewSnapshot, null);
  assert.equal(canCommitAssetImport(state.preview, state.previewFingerprint, fpB, true), false);

  // 3. B's automatic dry run rejects -> preview remains cleared and commit stays disabled
  const failedB = applyAssetImportFailure(state, reqB.requestId);
  assert.equal(failedB.applied, true);
  state = failedB.state;
  assert.equal(state.preview, null);
  assert.equal(isAssetImportPreviewStale(state.preview, state.previewFingerprint, fpB), false);
  assert.equal(canCommitAssetImport(state.preview, state.previewFingerprint, fpB, false), false);
});

test("late dry-run response from A is ignored after B replaces it (whether B fails or succeeds)", () => {
  const fileA = new File(["aaaa"], "spec.yaml", { lastModified: 1700000000000 });
  const fileB = new File(["bbbb"], "spec.yaml", { lastModified: 1700000000000 });

  const inputA = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileA, 1) });
  const fpA = computeAssetImportFingerprint(inputA);
  const previewA = makePreview({ dry_run: true, total_assets: 3 });

  const inputB = makeInput({ sourceMode: "file", file: toAssetImportFileIdentity(fileB, 2) });
  const fpB = computeAssetImportFingerprint(inputB);
  const previewB = makePreview({ dry_run: true, total_assets: 7 });

  // Case 1: A starts -> B starts -> B fails -> A's late response arrives -> commit stays disabled
  let state = INITIAL_ASSET_IMPORT_PREVIEW_STATE;
  const reqA = beginAssetImportRequest(state, true);
  state = reqA.state;
  const reqB = beginAssetImportRequest(state, true);
  state = reqB.state;

  const failedB = applyAssetImportFailure(state, reqB.requestId);
  assert.equal(failedB.applied, true);
  state = failedB.state;

  const lateA = applyAssetImportSuccess(state, reqA.requestId, previewA, fpA, inputA);
  assert.equal(lateA.applied, false);
  state = lateA.state;
  assert.equal(state.preview, null);
  assert.equal(canCommitAssetImport(state.preview, state.previewFingerprint, fpB, false), false);

  // Case 2: A starts -> B starts -> B succeeds -> A's late response arrives -> B's preview stays intact
  let state2 = INITIAL_ASSET_IMPORT_PREVIEW_STATE;
  const reqA2 = beginAssetImportRequest(state2, true);
  state2 = reqA2.state;
  const reqB2 = beginAssetImportRequest(state2, true);
  state2 = reqB2.state;

  const appliedB2 = applyAssetImportSuccess(state2, reqB2.requestId, previewB, fpB, inputB);
  assert.equal(appliedB2.applied, true);
  state2 = appliedB2.state;

  const lateA2 = applyAssetImportSuccess(state2, reqA2.requestId, previewA, fpA, inputA);
  assert.equal(lateA2.applied, false);
  state2 = lateA2.state;
  assert.equal(state2.preview, previewB);
  assert.equal(state2.previewFingerprint, fpB);
  assert.equal(canCommitAssetImport(state2.preview, state2.previewFingerprint, fpB, false), true);

  // Case 3: Clearing file invalidates in-flight request so late response cannot restore preview
  let state3 = INITIAL_ASSET_IMPORT_PREVIEW_STATE;
  const reqA3 = beginAssetImportRequest(state3, true);
  state3 = reqA3.state;
  state3 = resetAssetImportPreview(state3);
  const lateA3 = applyAssetImportSuccess(state3, reqA3.requestId, previewA, fpA, inputA);
  assert.equal(lateA3.applied, false);
  assert.equal(lateA3.state.preview, null);
});

test("failed commit preserves existing dry-run preview for retry", () => {
  const input = makeInput({ sourceMode: "paste", pasteText: "https://api.acme.com/v1/orders" });
  const fp = computeAssetImportFingerprint(input);
  const dryRunPreview = makePreview({ dry_run: true, total_assets: 2 });

  let state = INITIAL_ASSET_IMPORT_PREVIEW_STATE;
  const parseReq = beginAssetImportRequest(state, true);
  state = applyAssetImportSuccess(parseReq.state, parseReq.requestId, dryRunPreview, fp, input).state;

  const commitReq = beginAssetImportRequest(state, false);
  state = commitReq.state;
  assert.equal(state.preview, dryRunPreview);

  const failedCommit = applyAssetImportFailure(state, commitReq.requestId);
  assert.equal(failedCommit.applied, true);
  assert.equal(
    canCommitAssetImport(failedCommit.state.preview, failedCommit.state.previewFingerprint, fp, false),
    true,
  );
});
