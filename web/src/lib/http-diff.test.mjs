import {
  buildRedactedUnifiedDiff,
  computeHttpDiff,
  computeWordDiff,
  filterDiffRowsWithContext,
  formatSignedByteDelta,
  MAX_DIFF_BYTES,
  selectDefaultFindingBindings,
} from "./http-diff.ts";
import { redactRawHttpPacket } from "./traffic-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("computeHttpDiff aligns headers by name and highlights start-line and header value word diffs", () => {
  const respA = [
    "HTTP/1.1 403 Forbidden",
    "Date: Tue, 14 May 2024 06:22:18 GMT",
    "Content-Type: application/json",
    "Content-Length: 42",
    "X-Old-Header: keep-me",
    "",
    '{"error":"forbidden"}',
  ].join("\r\n");

  const respB = [
    "HTTP/1.1 200 OK",
    "Date: Tue, 14 May 2024 06:22:18 GMT",
    "Content-Type: application/json",
    "X-Added-Header: injected",
    "Content-Length: 1428",
    "",
    '{"order_id":1042}',
  ].join("\r\n");

  const result = computeHttpDiff(respA, respB);
  assert.equal(result.bodySkipped, false);
  assert.equal(result.notices.length, 0);

  // Start line should be modified with word-level tokens.
  const startRow = result.rows.find((r) => r.section === "start-line");
  assert.ok(startRow);
  assert.equal(startRow.kind, "mod");
  assert.ok(startRow.leftTokens?.some((t) => t.type === "del" && t.text.includes("403")));
  assert.ok(startRow.rightTokens?.some((t) => t.type === "add" && t.text.includes("200")));

  // Headers should align Content-Length across sides, mark X-Added-Header as add and X-Old-Header as del.
  const headerRows = result.rows.filter((r) => r.section === "header");
  const clRow = headerRows.find((r) => r.leftText?.startsWith("Content-Length:"));
  assert.ok(clRow);
  assert.equal(clRow.kind, "mod");
  assert.equal(clRow.rightText, "Content-Length: 1428");
  assert.ok(clRow.leftTokens?.some((t) => t.type === "del" && t.text === "42"));
  assert.ok(clRow.rightTokens?.some((t) => t.type === "add" && t.text === "1428"));

  const addedHeader = headerRows.find((r) => r.rightText === "X-Added-Header: injected");
  assert.equal(addedHeader?.kind, "add");
  const removedHeader = headerRows.find((r) => r.leftText === "X-Old-Header: keep-me");
  assert.equal(removedHeader?.kind, "del");
});

test("computeHttpDiff pretty-prints minified JSON bodies when formatJson is enabled", () => {
  const respA = [
    "HTTP/1.1 200 OK",
    "Content-Type: application/json; charset=utf-8",
    "",
    '{"order_id":1042,"status":"pending","amount":100}',
  ].join("\n");

  const respB = [
    "HTTP/1.1 200 OK",
    "Content-Type: application/json; charset=utf-8",
    "",
    '{"order_id":1042,"status":"paid","amount":100}',
  ].join("\n");

  const rawDiff = computeHttpDiff(respA, respB, { formatJson: false });
  const rawBodyRows = rawDiff.rows.filter((r) => r.section === "body");
  assert.equal(rawBodyRows.length, 1);
  assert.equal(rawBodyRows[0].kind, "mod");

  const jsonDiff = computeHttpDiff(respA, respB, { formatJson: true });
  assert.equal(jsonDiff.jsonFormattedA, true);
  assert.equal(jsonDiff.jsonFormattedB, true);

  const jsonBodyRows = jsonDiff.rows.filter((r) => r.section === "body");
  assert.equal(jsonBodyRows.length, 5);
  assert.equal(jsonBodyRows.filter((r) => r.kind === "same").length, 4);
  const changed = jsonBodyRows.find((r) => r.kind === "mod");
  assert.ok(changed);
  assert.ok(changed.leftText?.includes('"pending"'));
  assert.ok(changed.rightText?.includes('"paid"'));
});

test("computeHttpDiff falls back to header-only diff when body exceeds size cap", () => {
  const oversizedBody = "A".repeat(MAX_DIFF_BYTES + 128);
  const respA = `HTTP/1.1 200 OK\nContent-Type: text/plain\nX-Version: 1\n\n${oversizedBody}`;
  const respB = "HTTP/1.1 200 OK\nContent-Type: text/plain\nX-Version: 2\n\nsmall body";

  const result = computeHttpDiff(respA, respB);
  assert.equal(result.bodySkipped, true);
  assert.ok(result.notices.some((n) => n.reason === "oversized" && n.side === "a"));

  // Headers are still diffed accurately.
  const versionRow = result.rows.find((r) => r.leftText === "X-Version: 1");
  assert.equal(versionRow?.kind, "mod");
  assert.equal(versionRow?.rightText, "X-Version: 2");
  // No body rows emitted.
  assert.equal(result.rows.filter((r) => r.section === "body").length, 0);
});

test("computeHttpDiff detects binary bodies via content-type or NUL bytes and emits non-blocking notice", () => {
  const respA = "HTTP/1.1 200 OK\nContent-Type: image/png\nContent-Length: 100\n\nPNGDATA";
  const respB = "HTTP/1.1 200 OK\nContent-Type: image/png\nContent-Length: 200\n\nPNGDATA2";

  const byContentType = computeHttpDiff(respA, respB);
  assert.equal(byContentType.bodySkipped, true);
  assert.ok(byContentType.notices.some((n) => n.reason === "binary" && n.side === "both"));
  assert.equal(byContentType.rows.filter((r) => r.section === "body").length, 0);

  const byNulByte = computeHttpDiff(
    "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nabc\u0000def",
    "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nplain text",
  );
  assert.equal(byNulByte.bodySkipped, true);
  assert.ok(byNulByte.notices.some((n) => n.reason === "binary" && n.side === "a"));
});

test("computeHttpDiff keeps diffing truncated text preview while emitting a truncation notice", () => {
  const hash = "a".repeat(64);
  const respA = `HTTP/1.1 200 OK\nContent-Type: text/plain\n\nline1\n…[truncated] @blob sha256:${hash} (len=512000)`;
  const respB = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nline2";

  const result = computeHttpDiff(respA, respB);
  assert.equal(result.bodySkipped, false);
  assert.ok(result.notices.some((n) => n.reason === "truncated" && n.side === "a"));
  assert.ok(result.rows.some((r) => r.section === "body"));
});

test("filterDiffRowsWithContext collapses unchanged regions with gap rows", () => {
  const linesA = Array.from({ length: 20 }, (_, i) => `line-${i + 1}`);
  const linesB = [...linesA];
  linesB[10] = "line-11-changed";

  const diff = computeHttpDiff(`HTTP/1.1 200 OK\n\n${linesA.join("\n")}`, `HTTP/1.1 200 OK\n\n${linesB.join("\n")}`);
  const filtered = filterDiffRowsWithContext(diff.rows, 2);
  const gaps = filtered.filter((r) => r.kind === "gap");
  assert.equal(gaps.length, 2);
  assert.ok(filtered.some((r) => r.kind === "mod" && r.rightText === "line-11-changed"));
  assert.ok(filtered.length < diff.rows.length);
});

test("buildRedactedUnifiedDiff applies redactRawHttpPacket before diffing and never leaks secrets", () => {
  const reqA = [
    "POST /api/orders?token=secret_query_a_111 HTTP/1.1",
    "Host: api.example.test",
    "Authorization: Bearer secret_bearer_a_222",
    "Cookie: sid=secret_cookie_a_333",
    "Content-Type: application/json",
    "",
    '{"user":"alice","password":"secret_password_a_444","order_id":1001}',
  ].join("\n");

  const reqB = [
    "POST /api/orders?token=secret_query_b_555 HTTP/1.1",
    "Host: api.example.test",
    "Authorization: Bearer secret_bearer_b_666",
    "Cookie: sid=secret_cookie_b_777",
    "Content-Type: application/json",
    "",
    '{"user":"alice","password":"secret_password_b_888","order_id":1002}',
  ].join("\n");

  const unified = buildRedactedUnifiedDiff(reqA, reqB, redactRawHttpPacket, {
    formatJson: true,
    labelA: "A (baseline)",
    labelB: "B (proof)",
  });

  assert.ok(unified.includes("--- A (baseline)"));
  assert.ok(unified.includes("+++ B (proof)"));
  assert.ok(unified.includes("[REDACTED]"));
  assert.ok(unified.includes("1001"));
  assert.ok(unified.includes("1002"));

  for (const secret of [
    "secret_query_a_111",
    "secret_bearer_a_222",
    "secret_cookie_a_333",
    "secret_password_a_444",
    "secret_query_b_555",
    "secret_bearer_b_666",
    "secret_cookie_b_777",
    "secret_password_b_888",
  ]) {
    assert.ok(!unified.includes(secret), `Redacted unified diff leaked secret: ${secret}`);
  }
});

test("selectDefaultFindingBindings prefers baseline vs proof, then verification, then first two", () => {
  assert.equal(selectDefaultFindingBindings([]), null);
  assert.equal(selectDefaultFindingBindings([{ id: "1", role: "baseline" }]), null);

  assert.deepEqual(
    selectDefaultFindingBindings([
      { id: "sup-1", role: "supporting" },
      { id: "proof-1", role: "proof" },
      { id: "base-1", role: "baseline" },
      { id: "ver-1", role: "verification" },
    ]),
    ["base-1", "proof-1"],
  );

  assert.deepEqual(
    selectDefaultFindingBindings([
      { id: "base-1", role: "baseline" },
      { id: "sup-1", role: "supporting" },
      { id: "ver-1", role: "verification" },
    ]),
    ["base-1", "ver-1"],
  );

  assert.deepEqual(
    selectDefaultFindingBindings([
      { id: "sup-1", role: "supporting" },
      { id: "sup-2", role: "supporting" },
    ]),
    ["sup-1", "sup-2"],
  );
});

test("computeWordDiff and formatSignedByteDelta handle edge cases cleanly", () => {
  const wd = computeWordDiff("HTTP/1.1 403 Forbidden", "HTTP/1.1 200 OK");
  assert.equal(wd.left.map((t) => t.text).join(""), "HTTP/1.1 403 Forbidden");
  assert.equal(wd.right.map((t) => t.text).join(""), "HTTP/1.1 200 OK");

  assert.equal(formatSignedByteDelta(0), "0 B");
  assert.equal(formatSignedByteDelta(128), "+128 B");
  assert.equal(formatSignedByteDelta(-512), "-512 B");
  assert.equal(formatSignedByteDelta(1536), "+1.5 KB");
});
