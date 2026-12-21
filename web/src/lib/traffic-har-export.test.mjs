import {
  executeHarExport,
  extractHarEntryCountFromBlob,
  extractHarEntryCountFromPayload,
  formatHarExportSuccessMessage,
  MAX_HAR_ENTRY_COUNT_PARSE_BYTES,
} from "./traffic-har-export.ts";
import assert from "node:assert/strict";
import test from "node:test";

function createMockHarBackend(existingIds) {
  const existing = new Set(existingIds);
  return async (ids) => {
    const matched = ids.filter((id) => existing.has(id));
    if (matched.length === 0) {
      // Mirrors backend preflight 404 (traffic.ErrHARNoExchanges).
      throw new Error("未找到可导出的流量记录");
    }
    const harPayload = {
      log: {
        version: "1.2",
        creator: { name: "ARTEX", version: "1.0" },
        entries: matched.map((id) => ({
          startedDateTime: "2026-12-21T00:00:00.000Z",
          time: 12,
          request: { method: "GET", url: `https://example.test/items/${id}` },
          response: { status: 200 },
        })),
      },
    };
    const blob = new Blob([JSON.stringify(harPayload)], { type: "application/json;charset=utf-8" });
    return {
      exportedCount: await extractHarEntryCountFromBlob(blob),
      filename: "artex-traffic-mock.har",
    };
  };
}

test("partial missing records: UI success toast reports confirmed exported count instead of selected count", async () => {
  const successes = [];
  const errors = [];
  const exportHar = createMockHarBackend(["ex-1", "ex-3"]);

  const ok = await executeHarExport(["ex-1", "ex-missing", "ex-3"], {
    exportHar,
    onSuccess: (msg) => successes.push(msg),
    onError: (msg) => errors.push(msg),
  });

  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.equal(successes.length, 1);
  assert.equal(successes[0], "已导出 2 条脱敏流量为 HAR（另有 1 条缺失未导出）");
  assert.ok(!successes[0].includes("已导出 3 条"), "must not claim selected count as exported count");
});

test("all missing records: preflight 404 surfaces error toast without emitting a success toast", async () => {
  const successes = [];
  const errors = [];
  const exportHar = createMockHarBackend(["ex-1", "ex-2"]);

  const ok = await executeHarExport(["ex-missing-1", "ex-missing-2", "ex-missing-3"], {
    exportHar,
    onSuccess: (msg) => successes.push(msg),
    onError: (msg) => errors.push(msg),
  });

  assert.equal(ok, false);
  assert.deepEqual(successes, []);
  assert.deepEqual(errors, ["未找到可导出的流量记录"]);
});

test("all selected records present: UI success toast reports exact confirmed count", async () => {
  const successes = [];
  const errors = [];
  const exportHar = createMockHarBackend(["ex-1", "ex-2", "ex-3"]);

  const ok = await executeHarExport(["ex-1", "ex-2"], {
    exportHar,
    onSuccess: (msg) => successes.push(msg),
    onError: (msg) => errors.push(msg),
  });

  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.deepEqual(successes, ["已导出 2 条脱敏流量为 HAR"]);
});

test("unconfirmable count: UI success toast omits count instead of falling back to selected count", async () => {
  const successes = [];
  const errors = [];

  // Oversized blob skips JSON parsing and returns null exportedCount.
  const oversizedCount = await extractHarEntryCountFromBlob(
    {
      size: MAX_HAR_ENTRY_COUNT_PARSE_BYTES + 1,
      text: async () => {
        throw new Error("should not read oversized blob");
      },
    },
    MAX_HAR_ENTRY_COUNT_PARSE_BYTES,
  );
  assert.equal(oversizedCount, null);

  // Malformed JSON or non-HAR payload also returns null.
  assert.equal(await extractHarEntryCountFromBlob(new Blob(["not-json"])), null);
  assert.equal(extractHarEntryCountFromPayload({ log: { entries: "invalid" } }), null);

  const ok = await executeHarExport(["ex-1", "ex-2", "ex-3"], {
    exportHar: async () => ({ exportedCount: null, filename: "large.har" }),
    onSuccess: (msg) => successes.push(msg),
    onError: (msg) => errors.push(msg),
  });

  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.deepEqual(successes, ["已导出脱敏流量为 HAR"]);
  assert.ok(!successes[0].includes("3"), "must not write selected count when actual count is unconfirmed");
});

test("zero entries written after preflight: success message does not claim selected count was exported", () => {
  const message = formatHarExportSuccessMessage(3, 0);
  assert.equal(message, "已生成脱敏 HAR 文件，但未包含可导出的流量记录");
  assert.ok(!message.includes("已导出 3 条"));
});
