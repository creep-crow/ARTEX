import {
  buildCurlCommand,
  extractBlobMarker,
  isLikelyBinary,
  isRequestPacket,
  parseRawHttpRequest,
  redactRawHttpPacket,
} from "./traffic-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("buildCurlCommand generates redacted POSIX sh command by default", () => {
  const raw = [
    "POST /api/login?next=%2Fadmin&X-Amz-Signature=fake_curl_sig_001 HTTP/1.1",
    "Host: app.example.com:8443",
    "Content-Type: application/json",
    "Authorization: Bearer fake_curl_bearer_002",
    "Cookie: sid=fake_curl_cookie_003; role='admin'",
    "Content-Length: 42",
    "",
    '{"user":"alice","pass":"fake_curl_pass_004"}',
  ].join("\n");

  const cmd = buildCurlCommand(raw, {
    shell: "posix",
    requestUrl: "https://app.example.com:8443/api/login?next=%2Fadmin&X-Amz-Signature=fake_curl_sig_001",
  });
  assert.ok(cmd);
  assert.ok(
    cmd.startsWith("curl -X POST 'https://app.example.com:8443/api/login?next=%2Fadmin&X-Amz-Signature=[REDACTED]' \\"),
  );
  assert.ok(cmd.includes("-H 'Authorization: Bearer [REDACTED]'"));
  assert.ok(cmd.includes("-H 'Cookie: sid=[REDACTED]; role=[REDACTED]'"));
  assert.ok(cmd.includes(`--data-raw '{"user":"alice","pass":"[REDACTED]"}'`));
  assert.ok(!cmd.includes("Content-Length"));

  for (const secret of ["fake_curl_sig_001", "fake_curl_bearer_002", "fake_curl_cookie_003", "fake_curl_pass_004"]) {
    assert.ok(!cmd.includes(secret), `cURL command leaked synthetic secret: ${secret}`);
  }
});

test("buildCurlCommand generates PowerShell curl.exe command with proper quoting and default redaction", () => {
  const raw = [
    "POST /v1/echo?token=fake_ps_token_101 HTTP/1.1",
    "Host: api.example.com",
    "Authorization: Basic ZmFrZV9wczpwYXNz",
    "X-Note: it's $ok",
    "",
    "line1\npassword=fake_ps_pass_102",
  ].join("\n");

  const cmd = buildCurlCommand(raw, { shell: "powershell" });
  assert.ok(cmd);
  assert.ok(cmd.startsWith("curl.exe -X POST 'https://api.example.com/v1/echo?token=[REDACTED]' `"));
  assert.ok(cmd.includes("-H 'Authorization: Basic [REDACTED]'"));
  assert.ok(cmd.includes("-H 'X-Note: it''s $ok'"));
  assert.ok(cmd.includes('--data-raw "line1`npassword=[REDACTED]"'));
  assert.ok(!cmd.includes("fake_ps_token_101"));
  assert.ok(!cmd.includes("ZmFrZV9wczpwYXNz"));
  assert.ok(!cmd.includes("fake_ps_pass_102"));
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

test("redactRawHttpPacket redacts Authorization, Cookie, Set-Cookie, signed URLs, and sensitive bodies", () => {
  const syntheticSecrets = [
    "fake_pkt_amz_sig_201",
    "fake_pkt_amz_cred_202",
    "fake_pkt_bearer_203",
    "fake_pkt_cookie_204",
    "fake_pkt_apikey_205",
    "fake_pkt_referer_tok_206",
    "fake_pkt_json_secret_207",
    "fake_pkt_set_cookie_208",
    "fake_pkt_goog_sig_209",
    "fake_pkt_resp_jwt_210",
  ];

  const rawReq = [
    "POST /files/get?X-Amz-Signature=fake_pkt_amz_sig_201&X-Amz-Credential=fake_pkt_amz_cred_202&page=3 HTTP/1.1",
    "Host: storage.example.test",
    "Content-Type: application/json",
    "Authorization: Bearer fake_pkt_bearer_203",
    "Cookie: sid=fake_pkt_cookie_204; theme=dark",
    "X-API-Key: fake_pkt_apikey_205",
    "Referer: https://app.example.test/cb?access_token=fake_pkt_referer_tok_206",
    "",
    '{"user":"demo","client_secret":"fake_pkt_json_secret_207"}',
  ].join("\n");

  const rawResp = [
    "HTTP/1.1 302 Found",
    "Content-Type: application/json",
    "Set-Cookie: sid=fake_pkt_set_cookie_208; Path=/; HttpOnly; Secure",
    "Location: https://cdn.example.test/item?X-Goog-Signature=fake_pkt_goog_sig_209&dl=1",
    "",
    '{"ok":true,"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.fake_pkt_resp_jwt_210"}',
  ].join("\n");

  const redactedReq = redactRawHttpPacket(rawReq);
  const redactedResp = redactRawHttpPacket(rawResp);
  const combined = `${redactedReq}\n${redactedResp}`;

  for (const secret of syntheticSecrets) {
    assert.ok(!combined.includes(secret), `clipboard packet leaked synthetic secret: ${secret}`);
  }

  assert.ok(redactedReq.includes("X-Amz-Signature=[REDACTED]"));
  assert.ok(redactedReq.includes("page=3"));
  assert.ok(redactedReq.includes("Authorization: Bearer [REDACTED]"));
  assert.ok(redactedReq.includes("Cookie: sid=[REDACTED]; theme=[REDACTED]"));
  assert.ok(redactedReq.includes("X-API-Key: [REDACTED]"));
  assert.ok(redactedReq.includes('{"user":"demo","client_secret":"[REDACTED]"}'));

  assert.ok(redactedResp.includes("Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly; Secure"));
  assert.ok(redactedResp.includes("Location: https://cdn.example.test/item?X-Goog-Signature=[REDACTED]&dl=1"));
  assert.ok(redactedResp.includes('{"ok":true,"token":"[REDACTED]"}'));
});

test("redactRawHttpPacket preserves large integers and duplicate JSON keys while redacting all secret occurrences", () => {
  const raw = [
    "HTTP/1.1 200 OK",
    "Content-Type: application/json",
    "",
    '{"id":9007199254740993,"role":"user","role":"admin","token":"fake_dup_tok_1","token":"fake_dup_tok_2"}',
  ].join("\n");

  const redacted = redactRawHttpPacket(raw);
  assert.ok(!redacted.includes("fake_dup_tok_1"));
  assert.ok(!redacted.includes("fake_dup_tok_2"));
  assert.ok(
    redacted.includes('{"id":9007199254740993,"role":"user","role":"admin","token":"[REDACTED]","token":"[REDACTED]"}'),
  );
});

test("isRequestPacket and isLikelyBinary classify inputs accurately", () => {
  assert.equal(isRequestPacket("GET / HTTP/1.1\nHost: a.com"), true);
  assert.equal(isRequestPacket("HTTP/1.1 200 OK\nContent-Type: text/plain"), false);
  assert.equal(isLikelyBinary(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00]), "image/png"), true);
  assert.equal(isLikelyBinary(new TextEncoder().encode('{"ok":true}'), "application/json"), false);
});
