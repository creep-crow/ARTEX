import { BLOB_MARKER_RE, MAX_JSON_DEPTH, tokenizeJsonSpans } from "./json-tokenizer.mjs";
import assert from "node:assert/strict";
import test from "node:test";

function tokenPairs(input) {
  const tokens = tokenizeJsonSpans(input);
  assert.ok(tokens, `Expected valid token stream for: ${input}`);
  return tokens.map((t) => [t.kind, input.slice(t.start, t.end)]);
}

test("tokenizeJsonSpans lexes punctuation, whitespace, literals, and lossless 64-bit numbers", () => {
  const input = ' \t\r\n{"id": 9007199254740993, "arr": [true, false, null, -0, 3.14e-2, 1E+10]} ';
  assert.deepEqual(tokenPairs(input), [
    ["lbrace", "{"],
    ["string", '"id"'],
    ["colon", ":"],
    ["number", "9007199254740993"],
    ["comma", ","],
    ["string", '"arr"'],
    ["colon", ":"],
    ["lbracket", "["],
    ["literal", "true"],
    ["comma", ","],
    ["literal", "false"],
    ["comma", ","],
    ["literal", "null"],
    ["comma", ","],
    ["number", "-0"],
    ["comma", ","],
    ["number", "3.14e-2"],
    ["comma", ","],
    ["number", "1E+10"],
    ["rbracket", "]"],
    ["rbrace", "}"],
  ]);
  assert.equal(MAX_JSON_DEPTH, 512);
});

test("tokenizeJsonSpans validates RFC 8259 string escapes and unicode hex sequences", () => {
  const valid = '"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\uBEEF"';
  assert.deepEqual(tokenPairs(valid), [["string", valid]]);
  assert.deepEqual(tokenPairs('""'), [["string", '""']]);

  // Invalid escapes, incomplete/non-hex \uXXXX, unclosed strings, and raw control characters (< 0x20).
  const invalidStrings = [
    '"unterminated',
    '"trailing\\',
    '"bad\\aescape"',
    '"bad\\x20escape"',
    '"short\\u123"',
    '"nonhex\\u123g"',
    '"nonhex\\u12G4"',
    '"raw\nnewline"',
    '"raw\ttab"',
    '"raw\u0000nul"',
    '"raw\u001fctrl"',
  ];
  for (const s of invalidStrings) {
    assert.equal(tokenizeJsonSpans(s), null, `Expected null for invalid string: ${JSON.stringify(s)}`);
  }
});

test("tokenizeJsonSpans validates RFC 8259 numbers and rejects malformed tokens", () => {
  for (const validNum of [
    "0",
    "-0",
    "42",
    "-42",
    "0.5",
    "-0.123",
    "1e0",
    "1E0",
    "1e+5",
    "1e-5",
    "12345678901234567890",
  ]) {
    assert.deepEqual(tokenPairs(validNum), [["number", validNum]]);
  }

  const invalidInputs = [
    "01",
    "-01",
    "-",
    ".5",
    "1.",
    "1e",
    "1e+",
    "1e-",
    "+1",
    "tru",
    "fals",
    "nul",
    "undefined",
    "NaN",
    "Infinity",
    "'single'",
  ];
  for (const bad of invalidInputs) {
    assert.equal(tokenizeJsonSpans(bad), null, `Expected null for malformed input: ${bad}`);
  }
});

test("BLOB_MARKER_RE matches truncated blob markers statelessly", () => {
  assert.equal(BLOB_MARKER_RE.global, false);
  assert.equal(BLOB_MARKER_RE.sticky, false);

  const hash = "0123456789abcdef".repeat(4);
  const withNewline = `preview body\n…[truncated] @blob sha256:${hash} (len=1048576)`;
  const withoutNewline = `…[truncated] @blob sha256:${hash} (len=42)  `;

  // Repeated .exec() calls remain stateless across different inputs.
  for (let i = 0; i < 3; i += 1) {
    const m1 = BLOB_MARKER_RE.exec(withNewline);
    assert.ok(m1);
    assert.equal(m1[1], hash);
    assert.equal(m1[2], "1048576");

    const m2 = BLOB_MARKER_RE.exec(withoutNewline);
    assert.ok(m2);
    assert.equal(m2[1], hash);
    assert.equal(m2[2], "42");
  }

  // Rejects non-matching markers (short hash, uppercase hash, trailing non-whitespace).
  assert.equal(BLOB_MARKER_RE.exec(`…[truncated] @blob sha256:${"a".repeat(63)} (len=10)`), null);
  assert.equal(BLOB_MARKER_RE.exec(`…[truncated] @blob sha256:${"A".repeat(64)} (len=10)`), null);
  assert.equal(BLOB_MARKER_RE.exec(`…[truncated] @blob sha256:${hash} (len=10) trailing`), null);
});
