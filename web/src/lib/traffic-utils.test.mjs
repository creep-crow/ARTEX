import {
  buildCurlCommand,
  extractBlobMarker,
  isLikelyBinary,
  isRequestPacket,
  parseRawHttpRequest,
  syncContentLength,
} from "./traffic-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("buildCurlCommand generates POSIX sh command with Host fallback, cookies, and body", () => {
  const raw = [
    "POST /api/login?next=%2Fadmin HTTP/1.1",
    "Host: app.example.com:8443",
    "Content-Type: application/json",
    "Cookie: sid=abc; role='admin'",
    "Content-Length: 27",
    "",
    '{"user":"alice","pass":"x"}',
  ].join("\n");

  const cmd = buildCurlCommand(raw, {
    shell: "posix",
    requestUrl: "https://app.example.com:8443/api/login?next=%2Fadmin",
  });
  assert.ok(cmd);
  assert.ok(cmd.startsWith("curl -X POST 'https://app.example.com:8443/api/login?next=%2Fadmin' \\"));
  assert.ok(cmd.includes(`-H 'Cookie: sid=abc; role='\\''admin'\\'''`));
  assert.ok(cmd.includes(`--data-raw '{"user":"alice","pass":"x"}'`));
  assert.ok(!cmd.includes("Content-Length"));
});

test("buildCurlCommand generates PowerShell curl.exe command with proper quoting", () => {
  const raw = ["POST /v1/echo HTTP/1.1", "Host: api.example.com", "X-Note: it's $ok", "", "line1\nline2"].join("\n");

  const cmd = buildCurlCommand(raw, { shell: "powershell" });
  assert.ok(cmd);
  assert.ok(cmd.startsWith("curl.exe -X POST 'https://api.example.com/v1/echo' `"));
  assert.ok(cmd.includes("-H 'X-Note: it''s $ok'"));
  assert.ok(cmd.includes('--data-raw "line1`nline2"'));
});

test("buildCurlCommand supports Host fallback when Host header is missing", () => {
  const raw = "GET /health HTTP/1.1\nAccept: */*\n\n";
  const parsed = parseRawHttpRequest(raw, undefined, "10.0.0.5:80");
  assert.equal(parsed?.url, "http://10.0.0.5:80/health");
  const cmd = buildCurlCommand(raw, { shell: "posix", host: "10.0.0.5:80" });
  assert.ok(cmd?.includes("curl 'http://10.0.0.5:80/health'"));
});

test("buildCurlCommand supports binary placeholder for spilled bodies", () => {
  const hash = "a".repeat(64);
  const raw = `POST /upload HTTP/1.1\nHost: files.example.com\nContent-Type: application/octet-stream\n\npreview\n…[truncated] @blob sha256:${hash} (len=1048576)`;
  const marker = extractBlobMarker(raw);
  assert.deepEqual(marker, { hash, length: 1048576 });

  const cmd = buildCurlCommand(raw, { shell: "posix", binaryPlaceholder: "request-body.bin" });
  assert.ok(cmd?.includes("--data-binary '@request-body.bin'"));
  assert.ok(!cmd?.includes("@blob"));
});

test("syncContentLength updates existing Content-Length and adds one when body grows", () => {
  const withHeader = 'POST /items HTTP/1.1\nHost: api.test\nContent-Length: 2\n\n{"name":"你好"}';
  const updated = syncContentLength(withHeader);
  // {"name":"你好"} is 17 UTF-8 bytes
  assert.ok(updated.text.includes("Content-Length: 17\n\n"));
  assert.equal(updated.delta, 1);

  const withoutHeader = "POST /items HTTP/1.1\nHost: api.test\n\nabcdef";
  const added = syncContentLength(withoutHeader);
  assert.ok(added.text.includes("Content-Length: 6\n\nabcdef"));
  assert.ok(added.delta > 0);

  // Spilled blob marker should not overwrite Content-Length with preview length.
  const hash = "b".repeat(64);
  const spilled = `POST /up HTTP/1.1\nHost: api.test\nContent-Length: 999999\n\nprev\n…[truncated] @blob sha256:${hash} (len=999999)`;
  const untouched = syncContentLength(spilled);
  assert.equal(untouched.text, spilled);
  assert.equal(untouched.delta, 0);
});

test("isRequestPacket and isLikelyBinary classify inputs accurately", () => {
  assert.equal(isRequestPacket("GET / HTTP/1.1\nHost: a.com"), true);
  assert.equal(isRequestPacket("HTTP/1.1 200 OK\nContent-Type: text/plain"), false);
  assert.equal(isLikelyBinary(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00]), "image/png"), true);
  assert.equal(isLikelyBinary(new TextEncoder().encode('{"ok":true}'), "application/json"), false);
});
