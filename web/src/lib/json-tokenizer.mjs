// Shared RFC 8259 lossless JSON span tokenizer and truncated blob marker helper.
// Authored as plain ESM (.mjs + .d.mts) so it resolves cleanly under Next.js/tsc
// ("moduleResolution": "bundler") and Node 22 native type-stripping tests.

export const MAX_JSON_DEPTH = 512;

// Keep stateless (no /g or /y flags) so repeated .exec() calls across callers are safe.
export const BLOB_MARKER_RE = /\n?…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=(\d+)\)\s*$/;

function isJsonHexDigit(code) {
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66);
}

export function tokenizeJsonSpans(input) {
  const tokens = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input.charCodeAt(i);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i += 1;
      continue;
    }

    if (ch === 0x7b) {
      tokens.push({ kind: "lbrace", start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === 0x7d) {
      tokens.push({ kind: "rbrace", start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === 0x5b) {
      tokens.push({ kind: "lbracket", start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === 0x5d) {
      tokens.push({ kind: "rbracket", start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === 0x3a) {
      tokens.push({ kind: "colon", start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === 0x2c) {
      tokens.push({ kind: "comma", start: i, end: i + 1 });
      i += 1;
      continue;
    }

    if (ch === 0x22) {
      const start = i;
      i += 1;
      let closed = false;
      while (i < len) {
        const c = input.charCodeAt(i);
        if (c === 0x22) {
          i += 1;
          closed = true;
          break;
        }
        if (c === 0x5c) {
          i += 1;
          if (i >= len) return null;
          const esc = input.charCodeAt(i);
          if (
            esc === 0x22 ||
            esc === 0x5c ||
            esc === 0x2f ||
            esc === 0x62 ||
            esc === 0x66 ||
            esc === 0x6e ||
            esc === 0x72 ||
            esc === 0x74
          ) {
            i += 1;
          } else if (esc === 0x75) {
            if (i + 4 >= len) return null;
            for (let k = 1; k <= 4; k += 1) {
              if (!isJsonHexDigit(input.charCodeAt(i + k))) return null;
            }
            i += 5;
          } else {
            return null;
          }
          continue;
        }
        if (c < 0x20) return null;
        i += 1;
      }
      if (!closed) return null;
      tokens.push({ kind: "string", start, end: i });
      continue;
    }

    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      const start = i;
      if (ch === 0x2d) {
        i += 1;
        if (i >= len) return null;
      }
      const firstDigit = input.charCodeAt(i);
      if (firstDigit === 0x30) {
        i += 1;
        if (i < len && input.charCodeAt(i) >= 0x30 && input.charCodeAt(i) <= 0x39) {
          return null;
        }
      } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
        i += 1;
        while (i < len && input.charCodeAt(i) >= 0x30 && input.charCodeAt(i) <= 0x39) {
          i += 1;
        }
      } else {
        return null;
      }

      if (i < len && input.charCodeAt(i) === 0x2e) {
        i += 1;
        const fracStart = i;
        while (i < len && input.charCodeAt(i) >= 0x30 && input.charCodeAt(i) <= 0x39) {
          i += 1;
        }
        if (i === fracStart) return null;
      }

      if (i < len && (input.charCodeAt(i) === 0x65 || input.charCodeAt(i) === 0x45)) {
        i += 1;
        if (i < len && (input.charCodeAt(i) === 0x2b || input.charCodeAt(i) === 0x2d)) {
          i += 1;
        }
        const expStart = i;
        while (i < len && input.charCodeAt(i) >= 0x30 && input.charCodeAt(i) <= 0x39) {
          i += 1;
        }
        if (i === expStart) return null;
      }

      tokens.push({ kind: "number", start, end: i });
      continue;
    }

    if (input.startsWith("true", i)) {
      tokens.push({ kind: "literal", start: i, end: i + 4 });
      i += 4;
      continue;
    }
    if (input.startsWith("false", i)) {
      tokens.push({ kind: "literal", start: i, end: i + 5 });
      i += 5;
      continue;
    }
    if (input.startsWith("null", i)) {
      tokens.push({ kind: "literal", start: i, end: i + 4 });
      i += 4;
      continue;
    }

    return null;
  }

  return tokens;
}
