import {
  buildRepeaterComparePair,
  countLines,
  extractMethodFromRawRequest,
  extractPathFromRawRequest,
  formatRepeaterTarget,
  parseRepeaterTarget,
} from "./traffic-repeater.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseRepeaterTarget and formatRepeaterTarget handle host, port, and IPv6", () => {
  assert.deepEqual(parseRepeaterTarget("app.target.internal:8443", "https"), {
    host: "app.target.internal",
    port: 8443,
  });
  assert.deepEqual(parseRepeaterTarget("example.com", "https"), {
    host: "example.com",
    port: 443,
  });
  assert.deepEqual(parseRepeaterTarget("example.com", "http"), {
    host: "example.com",
    port: 80,
  });
  assert.deepEqual(parseRepeaterTarget("[::1]:8080", "http"), {
    host: "::1",
    port: 8080,
  });
  assert.equal(formatRepeaterTarget("app.target.internal", 443, "https"), "app.target.internal:443");
  assert.equal(formatRepeaterTarget("::1", 8080, "http"), "[::1]:8080");
});

test("extractMethodFromRawRequest and extractPathFromRawRequest parse HTTP request lines", () => {
  const raw = "POST /api/v1/users/role?debug=1 HTTP/1.1\r\nHost: app.target.internal\r\n\r\n{}";
  assert.equal(extractMethodFromRawRequest(raw), "POST");
  assert.equal(extractPathFromRawRequest(raw), "/api/v1/users/role?debug=1");
  assert.equal(countLines("a\nb\nc"), 3);
});

test("buildRepeaterComparePair selects previous and current history entries", () => {
  const entries = [
    { id: 30, seq: 3 },
    { id: 20, seq: 2 },
    { id: 10, seq: 1 },
  ];
  const pair = buildRepeaterComparePair(entries, 30);
  assert.ok(pair);
  assert.equal(pair[0].id, 20);
  assert.equal(pair[1].id, 30);
  assert.equal(buildRepeaterComparePair([entries[0]], 30), null);
});
