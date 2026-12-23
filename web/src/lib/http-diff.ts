// Pure TypeScript client-side HTTP packet diff utility.
// Kept free of local .ts imports so it runs directly under both Next.js/tsc
// and Node 22 native type-stripping (`node --test src/lib/*.test.mjs`).

// Matches MAX_CURL_INLINE_BYTES in traffic-utils.ts and traffic/traffic.go (256 KiB).
export const MAX_DIFF_BYTES = 256 * 1024;
export const MAX_DIFF_LINES = 4000;
const MAX_LCS_CELLS = 1_500_000;
const MAX_WORD_DIFF_LINE_CHARS = 2000;
const MAX_WORD_LCS_CELLS = 100_000;

const BLOB_MARKER_RE = /\n?…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=(\d+)\)\s*$/;

export type HttpPacketSection = "start-line" | "header" | "separator" | "body";

export interface WordDiffToken {
  type: "same" | "del" | "add";
  text: string;
}

export type DiffRowKind = "same" | "del" | "add" | "mod" | "gap";

export interface HttpDiffRow {
  kind: DiffRowKind;
  section: HttpPacketSection;
  leftLine: number | null;
  rightLine: number | null;
  leftText: string | null;
  rightText: string | null;
  leftTokens?: WordDiffToken[];
  rightTokens?: WordDiffToken[];
  skippedCount?: number;
}

export interface HttpDiffNotice {
  side: "a" | "b" | "both";
  reason: "binary" | "oversized" | "truncated" | "line-limit";
  message: string;
}

export interface HttpDiffSideMeta {
  binary?: boolean;
  truncated?: boolean;
  totalBytes?: number;
}

export interface ComputeHttpDiffOptions {
  formatJson?: boolean;
  maxBytes?: number;
  maxLines?: number;
  sideMetaA?: HttpDiffSideMeta;
  sideMetaB?: HttpDiffSideMeta;
}

export interface ParsedHttpHeader {
  name: string;
  key: string;
  value: string;
  raw: string;
}

export interface ParsedHttpPacket {
  startLine: string;
  headers: ParsedHttpHeader[];
  hasBodySeparator: boolean;
  body: string;
  contentType: string;
  byteLength: number;
  bodyByteLength: number;
  blobLength: number | null;
}

export interface HttpDiffStats {
  added: number;
  removed: number;
  modified: number;
  unchanged: number;
  totalChanges: number;
}

export interface HttpDiffResult {
  rows: HttpDiffRow[];
  notices: HttpDiffNotice[];
  bodySkipped: boolean;
  stats: HttpDiffStats;
  byteLengthA: number;
  byteLengthB: number;
  byteDelta: number;
  jsonFormattedA: boolean;
  jsonFormattedB: boolean;
}

const textEncoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  if (!text) return 0;
  return textEncoder.encode(text).byteLength;
}

function isBinaryContentType(contentType: string): boolean {
  const ct = contentType.toLowerCase();
  return (
    ct.startsWith("image/") ||
    ct.startsWith("audio/") ||
    ct.startsWith("video/") ||
    ct.includes("octet-stream") ||
    ct.includes("application/zip") ||
    ct.includes("application/gzip") ||
    ct.includes("application/pdf") ||
    ct.includes("application/protobuf") ||
    ct.includes("font/")
  );
}

export function isLikelyBinaryBody(body: string, contentType = ""): boolean {
  if (isBinaryContentType(contentType)) return true;
  if (!body) return false;
  const bytes = textEncoder.encode(body.slice(0, 4096));
  const sampleLen = Math.min(bytes.length, 4096);
  if (sampleLen === 0) return false;
  let nonText = 0;
  for (let i = 0; i < sampleLen; i += 1) {
    const b = bytes[i];
    if (b === 0) return true;
    if (b < 0x09 || (b > 0x0d && b < 0x20)) nonText += 1;
  }
  return nonText / sampleLen > 0.1;
}

export function parseHttpPacket(raw: string): ParsedHttpPacket {
  const normalized = raw.replaceAll("\r\n", "\n");
  if (!normalized) {
    return {
      startLine: "",
      headers: [],
      hasBodySeparator: false,
      body: "",
      contentType: "",
      byteLength: 0,
      bodyByteLength: 0,
      blobLength: null,
    };
  }

  const sepIdx = normalized.indexOf("\n\n");
  const headPart = sepIdx >= 0 ? normalized.slice(0, sepIdx) : normalized;
  const bodyPart = sepIdx >= 0 ? normalized.slice(sepIdx + 2) : "";
  const headLines = headPart.split("\n");
  const startLine = headLines[0] ?? "";

  const headers: ParsedHttpHeader[] = [];
  let contentType = "";
  for (let i = 1; i < headLines.length; i += 1) {
    const line = headLines[i];
    if (line === "") continue;
    const colon = line.indexOf(":");
    if (colon > 0) {
      const name = line.slice(0, colon).trim();
      const value = line.slice(colon + 1).trim();
      const key = name.toLowerCase();
      if (key === "content-type" && !contentType) {
        contentType = value;
      }
      headers.push({ name, key, value, raw: line });
    } else {
      headers.push({ name: "", key: `__raw_${i}:${line.toLowerCase()}`, value: line, raw: line });
    }
  }

  const blobMatch = BLOB_MARKER_RE.exec(bodyPart);
  const blobLength = blobMatch ? Number(blobMatch[2]) : null;

  return {
    startLine,
    headers,
    hasBodySeparator: sepIdx >= 0,
    body: bodyPart,
    contentType,
    byteLength: utf8ByteLength(normalized),
    bodyByteLength: utf8ByteLength(bodyPart),
    blobLength,
  };
}

const MAX_JSON_DEPTH = 512;

type JsonTokenKind =
  | "lbrace"
  | "rbrace"
  | "lbracket"
  | "rbracket"
  | "colon"
  | "comma"
  | "string"
  | "number"
  | "literal";

interface JsonToken {
  kind: JsonTokenKind;
  raw: string;
}

function isHexDigit(code: number): boolean {
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66);
}

function tokenizeJson(input: string): JsonToken[] | null {
  const tokens: JsonToken[] = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input.charCodeAt(i);

    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i += 1;
      continue;
    }

    if (ch === 0x7b) {
      tokens.push({ kind: "lbrace", raw: "{" });
      i += 1;
      continue;
    }
    if (ch === 0x7d) {
      tokens.push({ kind: "rbrace", raw: "}" });
      i += 1;
      continue;
    }
    if (ch === 0x5b) {
      tokens.push({ kind: "lbracket", raw: "[" });
      i += 1;
      continue;
    }
    if (ch === 0x5d) {
      tokens.push({ kind: "rbracket", raw: "]" });
      i += 1;
      continue;
    }
    if (ch === 0x3a) {
      tokens.push({ kind: "colon", raw: ":" });
      i += 1;
      continue;
    }
    if (ch === 0x2c) {
      tokens.push({ kind: "comma", raw: "," });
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
              if (!isHexDigit(input.charCodeAt(i + k))) return null;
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
      tokens.push({ kind: "string", raw: input.slice(start, i) });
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

      tokens.push({ kind: "number", raw: input.slice(start, i) });
      continue;
    }

    if (input.startsWith("true", i)) {
      tokens.push({ kind: "literal", raw: "true" });
      i += 4;
      continue;
    }
    if (input.startsWith("false", i)) {
      tokens.push({ kind: "literal", raw: "false" });
      i += 5;
      continue;
    }
    if (input.startsWith("null", i)) {
      tokens.push({ kind: "literal", raw: "null" });
      i += 4;
      continue;
    }

    return null;
  }

  return tokens;
}

function formatJsonLossless(input: string): string | null {
  const tokens = tokenizeJson(input);
  if (!tokens || tokens.length === 0) return null;

  const out: string[] = [];
  let pos = 0;

  const parseValue = (depth: number): boolean => {
    if (depth > MAX_JSON_DEPTH || pos >= tokens.length) return false;
    const tok = tokens[pos];

    if (tok.kind === "lbrace") {
      pos += 1;
      if (pos < tokens.length && tokens[pos].kind === "rbrace") {
        pos += 1;
        out.push("{}");
        return true;
      }
      out.push("{\n");
      const childIndent = "  ".repeat(depth + 1);
      while (true) {
        if (pos >= tokens.length || tokens[pos].kind !== "string") return false;
        out.push(childIndent, tokens[pos].raw);
        pos += 1;

        if (pos >= tokens.length || tokens[pos].kind !== "colon") return false;
        out.push(": ");
        pos += 1;

        if (!parseValue(depth + 1)) return false;

        if (pos < tokens.length && tokens[pos].kind === "comma") {
          out.push(",\n");
          pos += 1;
          continue;
        }
        break;
      }
      if (pos >= tokens.length || tokens[pos].kind !== "rbrace") return false;
      pos += 1;
      out.push("\n", "  ".repeat(depth), "}");
      return true;
    }

    if (tok.kind === "lbracket") {
      pos += 1;
      if (pos < tokens.length && tokens[pos].kind === "rbracket") {
        pos += 1;
        out.push("[]");
        return true;
      }
      out.push("[\n");
      const childIndent = "  ".repeat(depth + 1);
      while (true) {
        out.push(childIndent);
        if (!parseValue(depth + 1)) return false;

        if (pos < tokens.length && tokens[pos].kind === "comma") {
          out.push(",\n");
          pos += 1;
          continue;
        }
        break;
      }
      if (pos >= tokens.length || tokens[pos].kind !== "rbracket") return false;
      pos += 1;
      out.push("\n", "  ".repeat(depth), "]");
      return true;
    }

    if (tok.kind === "string" || tok.kind === "number" || tok.kind === "literal") {
      out.push(tok.raw);
      pos += 1;
      return true;
    }

    return false;
  };

  if (!parseValue(0) || pos !== tokens.length) return null;
  return out.join("");
}

export function tryFormatJsonBody(body: string, contentType = ""): { text: string; formatted: boolean } {
  if (!body) return { text: body, formatted: false };
  const trimmed = body.trim();
  if (!trimmed) return { text: body, formatted: false };
  const looksJson =
    contentType.toLowerCase().includes("json") ||
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"));
  if (!looksJson) return { text: body, formatted: false };
  const formatted = formatJsonLossless(trimmed);
  if (formatted === null) {
    return { text: body, formatted: false };
  }
  return { text: formatted, formatted: true };
}

export function tokenizeWords(text: string): string[] {
  if (!text) return [];
  // Split into contiguous word/number runs, whitespace runs, or individual punctuation characters.
  return text.match(/[A-Za-z0-9_]+|\s+|[^\sA-Za-z0-9_]/g) ?? [text];
}

function mergeTokens(tokens: WordDiffToken[]): WordDiffToken[] {
  const merged: WordDiffToken[] = [];
  for (const tok of tokens) {
    if (!tok.text) continue;
    const prev = merged[merged.length - 1];
    if (prev && prev.type === tok.type) {
      prev.text += tok.text;
    } else {
      merged.push({ type: tok.type, text: tok.text });
    }
  }
  return merged;
}

export function computeWordDiff(oldText: string, newText: string): { left: WordDiffToken[]; right: WordDiffToken[] } {
  if (oldText === newText) {
    const same: WordDiffToken[] = oldText ? [{ type: "same", text: oldText }] : [];
    return { left: same, right: same.map((t) => ({ ...t })) };
  }
  if (!oldText) {
    return { left: [], right: [{ type: "add", text: newText }] };
  }
  if (!newText) {
    return { left: [{ type: "del", text: oldText }], right: [] };
  }
  if (oldText.length > MAX_WORD_DIFF_LINE_CHARS || newText.length > MAX_WORD_DIFF_LINE_CHARS) {
    return {
      left: [{ type: "del", text: oldText }],
      right: [{ type: "add", text: newText }],
    };
  }

  const a = tokenizeWords(oldText);
  const b = tokenizeWords(newText);

  // Trim common prefix and suffix tokens.
  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) prefix += 1;

  let suffix = 0;
  while (suffix < minLen - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) {
    suffix += 1;
  }

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);

  const left: WordDiffToken[] = [];
  const right: WordDiffToken[] = [];

  if (prefix > 0) {
    const pText = a.slice(0, prefix).join("");
    left.push({ type: "same", text: pText });
    right.push({ type: "same", text: pText });
  }

  const m = aMid.length;
  const n = bMid.length;
  if (m === 0 && n > 0) {
    right.push({ type: "add", text: bMid.join("") });
  } else if (n === 0 && m > 0) {
    left.push({ type: "del", text: aMid.join("") });
  } else if (m * n > MAX_WORD_LCS_CELLS) {
    left.push({ type: "del", text: aMid.join("") });
    right.push({ type: "add", text: bMid.join("") });
  } else if (m > 0 && n > 0) {
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);
    for (let i = 1; i <= m; i += 1) {
      const rowOffset = i * cols;
      const prevRowOffset = (i - 1) * cols;
      for (let j = 1; j <= n; j += 1) {
        if (aMid[i - 1] === bMid[j - 1]) {
          dp[rowOffset + j] = dp[prevRowOffset + j - 1] + 1;
        } else {
          const up = dp[prevRowOffset + j];
          const lt = dp[rowOffset + j - 1];
          dp[rowOffset + j] = up >= lt ? up : lt;
        }
      }
    }

    const ops: Array<{ type: "same" | "del" | "add"; text: string }> = [];
    let i = m;
    let j = n;
    while (i > 0 || j > 0) {
      if (i > 0 && j > 0 && aMid[i - 1] === bMid[j - 1]) {
        ops.push({ type: "same", text: aMid[i - 1] });
        i -= 1;
        j -= 1;
      } else if (j > 0 && (i === 0 || dp[i * cols + (j - 1)] >= dp[(i - 1) * cols + j])) {
        ops.push({ type: "add", text: bMid[j - 1] });
        j -= 1;
      } else {
        ops.push({ type: "del", text: aMid[i - 1] });
        i -= 1;
      }
    }
    ops.reverse();
    for (const op of ops) {
      if (op.type === "same") {
        left.push({ type: "same", text: op.text });
        right.push({ type: "same", text: op.text });
      } else if (op.type === "del") {
        left.push({ type: "del", text: op.text });
      } else {
        right.push({ type: "add", text: op.text });
      }
    }
  }

  if (suffix > 0) {
    const sText = a.slice(a.length - suffix).join("");
    left.push({ type: "same", text: sText });
    right.push({ type: "same", text: sText });
  }

  return { left: mergeTokens(left), right: mergeTokens(right) };
}

type LineOp =
  | { type: "same"; aIdx: number; bIdx: number }
  | { type: "del"; aIdx: number }
  | { type: "add"; bIdx: number };

function diffSequenceKeys(
  keysA: readonly string[],
  keysB: readonly string[],
  maxLines: number,
): { ops: LineOp[]; hitLimit: boolean } {
  const ops: LineOp[] = [];
  let prefix = 0;
  const minLen = Math.min(keysA.length, keysB.length);
  while (prefix < minLen && keysA[prefix] === keysB[prefix]) {
    ops.push({ type: "same", aIdx: prefix, bIdx: prefix });
    prefix += 1;
  }

  let suffix = 0;
  while (suffix < minLen - prefix && keysA[keysA.length - 1 - suffix] === keysB[keysB.length - 1 - suffix]) {
    suffix += 1;
  }

  const m = keysA.length - prefix - suffix;
  const n = keysB.length - prefix - suffix;
  let hitLimit = false;

  if (m === 0 && n > 0) {
    for (let j = 0; j < n; j += 1) ops.push({ type: "add", bIdx: prefix + j });
  } else if (n === 0 && m > 0) {
    for (let i = 0; i < m; i += 1) ops.push({ type: "del", aIdx: prefix + i });
  } else if (m > maxLines || n > maxLines || m * n > MAX_LCS_CELLS) {
    hitLimit = true;
    const common = Math.max(m, n);
    for (let k = 0; k < common; k += 1) {
      if (k < m && k < n && keysA[prefix + k] === keysB[prefix + k]) {
        ops.push({ type: "same", aIdx: prefix + k, bIdx: prefix + k });
      } else {
        if (k < m) ops.push({ type: "del", aIdx: prefix + k });
        if (k < n) ops.push({ type: "add", bIdx: prefix + k });
      }
    }
  } else if (m > 0 && n > 0) {
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);
    for (let i = 1; i <= m; i += 1) {
      const rowOffset = i * cols;
      const prevRowOffset = (i - 1) * cols;
      for (let j = 1; j <= n; j += 1) {
        if (keysA[prefix + i - 1] === keysB[prefix + j - 1]) {
          dp[rowOffset + j] = dp[prevRowOffset + j - 1] + 1;
        } else {
          const up = dp[prevRowOffset + j];
          const lt = dp[rowOffset + j - 1];
          dp[rowOffset + j] = up >= lt ? up : lt;
        }
      }
    }

    const midOps: LineOp[] = [];
    let i = m;
    let j = n;
    while (i > 0 || j > 0) {
      if (i > 0 && j > 0 && keysA[prefix + i - 1] === keysB[prefix + j - 1]) {
        midOps.push({ type: "same", aIdx: prefix + i - 1, bIdx: prefix + j - 1 });
        i -= 1;
        j -= 1;
      } else if (j > 0 && (i === 0 || dp[i * cols + (j - 1)] >= dp[(i - 1) * cols + j])) {
        midOps.push({ type: "add", bIdx: prefix + j - 1 });
        j -= 1;
      } else {
        midOps.push({ type: "del", aIdx: prefix + i - 1 });
        i -= 1;
      }
    }
    midOps.reverse();
    for (const op of midOps) ops.push(op);
  }

  for (let s = suffix - 1; s >= 0; s -= 1) {
    ops.push({
      type: "same",
      aIdx: keysA.length - 1 - s,
      bIdx: keysB.length - 1 - s,
    });
  }

  return { ops, hitLimit };
}

function formatKiB(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KiB`;
  return `${bytes} B`;
}

function resolveNoticeSide(sideA: boolean, sideB: boolean): { side: "a" | "b" | "both"; label: string } {
  if (sideA && sideB) return { side: "both", label: "A 与 B" };
  if (sideA) return { side: "a", label: "A" };
  return { side: "b", label: "B" };
}

export function computeHttpDiff(rawA: string, rawB: string, options: ComputeHttpDiffOptions = {}): HttpDiffResult {
  const maxBytes = options.maxBytes ?? MAX_DIFF_BYTES;
  const maxLines = options.maxLines ?? MAX_DIFF_LINES;
  const formatJson = options.formatJson ?? false;

  const pktA = parseHttpPacket(rawA);
  const pktB = parseHttpPacket(rawB);

  const notices: HttpDiffNotice[] = [];
  const rows: HttpDiffRow[] = [];

  let leftLineNum = 1;
  let rightLineNum = 1;

  // 1. Start line
  if (pktA.startLine || pktB.startLine) {
    if (pktA.startLine === pktB.startLine) {
      rows.push({
        kind: "same",
        section: "start-line",
        leftLine: leftLineNum++,
        rightLine: rightLineNum++,
        leftText: pktA.startLine,
        rightText: pktB.startLine,
      });
    } else if (!pktA.startLine) {
      rows.push({
        kind: "add",
        section: "start-line",
        leftLine: null,
        rightLine: rightLineNum++,
        leftText: null,
        rightText: pktB.startLine,
      });
    } else if (!pktB.startLine) {
      rows.push({
        kind: "del",
        section: "start-line",
        leftLine: leftLineNum++,
        rightLine: null,
        leftText: pktA.startLine,
        rightText: null,
      });
    } else {
      const wd = computeWordDiff(pktA.startLine, pktB.startLine);
      rows.push({
        kind: "mod",
        section: "start-line",
        leftLine: leftLineNum++,
        rightLine: rightLineNum++,
        leftText: pktA.startLine,
        rightText: pktB.startLine,
        leftTokens: wd.left,
        rightTokens: wd.right,
      });
    }
  }

  // 2. Headers (aligned by case-insensitive header name)
  const headerKeysA = pktA.headers.map((h) => h.key);
  const headerKeysB = pktB.headers.map((h) => h.key);
  const { ops: headerOps } = diffSequenceKeys(headerKeysA, headerKeysB, maxLines);

  for (const op of headerOps) {
    if (op.type === "same") {
      const ha = pktA.headers[op.aIdx];
      const hb = pktB.headers[op.bIdx];
      if (ha.raw === hb.raw) {
        rows.push({
          kind: "same",
          section: "header",
          leftLine: leftLineNum++,
          rightLine: rightLineNum++,
          leftText: ha.raw,
          rightText: hb.raw,
        });
      } else {
        const wd = computeWordDiff(ha.raw, hb.raw);
        rows.push({
          kind: "mod",
          section: "header",
          leftLine: leftLineNum++,
          rightLine: rightLineNum++,
          leftText: ha.raw,
          rightText: hb.raw,
          leftTokens: wd.left,
          rightTokens: wd.right,
        });
      }
    } else if (op.type === "del") {
      const ha = pktA.headers[op.aIdx];
      rows.push({
        kind: "del",
        section: "header",
        leftLine: leftLineNum++,
        rightLine: null,
        leftText: ha.raw,
        rightText: null,
      });
    } else {
      const hb = pktB.headers[op.bIdx];
      rows.push({
        kind: "add",
        section: "header",
        leftLine: null,
        rightLine: rightLineNum++,
        leftText: null,
        rightText: hb.raw,
      });
    }
  }

  // 3. Body checks (binary / oversized / truncated)
  const effectiveBytesA = options.sideMetaA?.totalBytes ?? pktA.blobLength ?? pktA.bodyByteLength;
  const effectiveBytesB = options.sideMetaB?.totalBytes ?? pktB.blobLength ?? pktB.bodyByteLength;

  const binaryA = options.sideMetaA?.binary === true || isLikelyBinaryBody(pktA.body, pktA.contentType);
  const binaryB = options.sideMetaB?.binary === true || isLikelyBinaryBody(pktB.body, pktB.contentType);

  const oversizedA = pktA.bodyByteLength > maxBytes || pktA.byteLength > maxBytes;
  const oversizedB = pktB.bodyByteLength > maxBytes || pktB.byteLength > maxBytes;

  const truncatedA = options.sideMetaA?.truncated === true || pktA.blobLength !== null;
  const truncatedB = options.sideMetaB?.truncated === true || pktB.blobLength !== null;

  let bodySkipped = false;

  if (binaryA || binaryB) {
    bodySkipped = true;
    const { side, label: sideLabel } = resolveNoticeSide(binaryA, binaryB);
    notices.push({
      side,
      reason: "binary",
      message: `${sideLabel} 侧正文为二进制内容，已跳过正文对比，仅展示起始行与请求/响应头差异。`,
    });
  } else if (oversizedA || oversizedB) {
    bodySkipped = true;
    const { side, label: sideLabel } = resolveNoticeSide(oversizedA, oversizedB);
    notices.push({
      side,
      reason: "oversized",
      message: `${sideLabel} 侧正文超过前端对比上限（${formatKiB(maxBytes)}），已降级为仅对比起始行与头部。`,
    });
  } else if (truncatedA || truncatedB) {
    const { side, label: sideLabel } = resolveNoticeSide(truncatedA, truncatedB);
    notices.push({
      side,
      reason: "truncated",
      message: `${sideLabel} 侧正文在采集或预览阶段已截断，当前仅对已加载的文本片段进行对比。`,
    });
  }

  let jsonFormattedA = false;
  let jsonFormattedB = false;

  // 4. Blank separator + body diff
  const hasAnyBody = Boolean(pktA.body || pktB.body);
  if (!bodySkipped && (pktA.hasBodySeparator || pktB.hasBodySeparator || hasAnyBody)) {
    rows.push({
      kind: "same",
      section: "separator",
      leftLine: pktA.hasBodySeparator || pktA.body ? leftLineNum++ : null,
      rightLine: pktB.hasBodySeparator || pktB.body ? rightLineNum++ : null,
      leftText: pktA.hasBodySeparator || pktA.body ? "" : null,
      rightText: pktB.hasBodySeparator || pktB.body ? "" : null,
    });

    if (hasAnyBody) {
      let bodyA = pktA.body;
      let bodyB = pktB.body;
      if (formatJson) {
        const fa = tryFormatJsonBody(bodyA, pktA.contentType);
        const fb = tryFormatJsonBody(bodyB, pktB.contentType);
        bodyA = fa.text;
        bodyB = fb.text;
        jsonFormattedA = fa.formatted;
        jsonFormattedB = fb.formatted;
      }

      const linesA = bodyA ? bodyA.split("\n") : [];
      const linesB = bodyB ? bodyB.split("\n") : [];
      const { ops: bodyOps, hitLimit } = diffSequenceKeys(linesA, linesB, maxLines);

      if (hitLimit) {
        notices.push({
          side: "both",
          reason: "line-limit",
          message: `正文行数较多，已切换为快速逐行对齐模式以保持界面流畅。`,
        });
      }

      // Group consecutive del + add runs into paired mod rows for clean side-by-side rendering.
      let idx = 0;
      while (idx < bodyOps.length) {
        const op = bodyOps[idx];
        if (op.type === "same") {
          rows.push({
            kind: "same",
            section: "body",
            leftLine: leftLineNum++,
            rightLine: rightLineNum++,
            leftText: linesA[op.aIdx],
            rightText: linesB[op.bIdx],
          });
          idx += 1;
          continue;
        }

        const dels: number[] = [];
        const adds: number[] = [];
        while (idx < bodyOps.length && bodyOps[idx].type !== "same") {
          const cur = bodyOps[idx];
          if (cur.type === "del") dels.push(cur.aIdx);
          else if (cur.type === "add") adds.push(cur.bIdx);
          idx += 1;
        }

        const paired = Math.min(dels.length, adds.length);
        for (let p = 0; p < paired; p += 1) {
          const lt = linesA[dels[p]];
          const rt = linesB[adds[p]];
          const wd = computeWordDiff(lt, rt);
          rows.push({
            kind: "mod",
            section: "body",
            leftLine: leftLineNum++,
            rightLine: rightLineNum++,
            leftText: lt,
            rightText: rt,
            leftTokens: wd.left,
            rightTokens: wd.right,
          });
        }
        for (let d = paired; d < dels.length; d += 1) {
          rows.push({
            kind: "del",
            section: "body",
            leftLine: leftLineNum++,
            rightLine: null,
            leftText: linesA[dels[d]],
            rightText: null,
          });
        }
        for (let a = paired; a < adds.length; a += 1) {
          rows.push({
            kind: "add",
            section: "body",
            leftLine: null,
            rightLine: rightLineNum++,
            leftText: null,
            rightText: linesB[adds[a]],
          });
        }
      }
    }
  }

  let added = 0;
  let removed = 0;
  let modified = 0;
  let unchanged = 0;
  for (const row of rows) {
    if (row.kind === "add") added += 1;
    else if (row.kind === "del") removed += 1;
    else if (row.kind === "mod") modified += 1;
    else if (row.kind === "same") unchanged += 1;
  }

  const byteLengthA = Math.max(pktA.byteLength, effectiveBytesA);
  const byteLengthB = Math.max(pktB.byteLength, effectiveBytesB);

  return {
    rows,
    notices,
    bodySkipped,
    stats: {
      added,
      removed,
      modified,
      unchanged,
      totalChanges: added + removed + modified,
    },
    byteLengthA,
    byteLengthB,
    byteDelta: byteLengthB - byteLengthA,
    jsonFormattedA,
    jsonFormattedB,
  };
}

export function filterDiffRowsWithContext(rows: readonly HttpDiffRow[], contextLines = 3): HttpDiffRow[] {
  const n = rows.length;
  if (n === 0) return [];

  const keep = new Uint8Array(n);
  let hasChanges = false;
  for (let i = 0; i < n; i += 1) {
    const kind = rows[i].kind;
    if (kind === "add" || kind === "del" || kind === "mod") {
      hasChanges = true;
      const start = Math.max(0, i - contextLines);
      const end = Math.min(n - 1, i + contextLines);
      for (let k = start; k <= end; k += 1) {
        keep[k] = 1;
      }
    }
  }

  if (!hasChanges) return [];

  const filtered: HttpDiffRow[] = [];
  let i = 0;
  while (i < n) {
    if (keep[i]) {
      filtered.push(rows[i]);
      i += 1;
    } else {
      let skipped = 0;
      while (i < n && !keep[i]) {
        skipped += 1;
        i += 1;
      }
      filtered.push({
        kind: "gap",
        section: "body",
        leftLine: null,
        rightLine: null,
        leftText: null,
        rightText: null,
        skippedCount: skipped,
      });
    }
  }
  return filtered;
}

export function formatUnifiedDiffText(
  result: HttpDiffResult,
  labels: { labelA?: string; labelB?: string } = {},
): string {
  const labelA = labels.labelA ?? "A";
  const labelB = labels.labelB ?? "B";
  const out: string[] = [`--- ${labelA}`, `+++ ${labelB}`];

  for (const notice of result.notices) {
    out.push(`# ${notice.message}`);
  }

  for (const row of result.rows) {
    if (row.kind === "gap") {
      out.push(`@@ ... ${row.skippedCount ?? 0} unchanged lines ... @@`);
    } else if (row.kind === "same") {
      out.push(` ${row.leftText ?? row.rightText ?? ""}`);
    } else if (row.kind === "del") {
      out.push(`-${row.leftText ?? ""}`);
    } else if (row.kind === "add") {
      out.push(`+${row.rightText ?? ""}`);
    } else if (row.kind === "mod") {
      out.push(`-${row.leftText ?? ""}`);
      out.push(`+${row.rightText ?? ""}`);
    }
  }

  return out.join("\n");
}

/**
 * Redacts both HTTP packets via `redactPacket` (e.g. `redactRawHttpPacket`)
 * BEFORE computing the diff and formatting unified diff output so secrets
 * never leak into the clipboard.
 */
export function buildRedactedUnifiedDiff(
  rawA: string,
  rawB: string,
  redactPacket: (raw: string) => string,
  options: ComputeHttpDiffOptions & { labelA?: string; labelB?: string; onlyChanges?: boolean } = {},
): string {
  const safeA = redactPacket(rawA);
  const safeB = redactPacket(rawB);
  const diff = computeHttpDiff(safeA, safeB, options);
  const rows = options.onlyChanges ? filterDiffRowsWithContext(diff.rows) : diff.rows;
  return formatUnifiedDiffText({ ...diff, rows }, { labelA: options.labelA, labelB: options.labelB });
}

/**
 * Picks default (sideA, sideB) binding IDs for a finding's traffic evidence:
 * - Side A: first `baseline` binding if present, otherwise first binding.
 * - Side B: first `proof` binding (not equal to A), else first `verification`
 *   binding (not equal to A), else first remaining binding.
 */
export function selectDefaultFindingBindings<T extends { id: string; role: string }>(
  bindings: readonly T[],
): [string, string] | null {
  if (bindings.length < 2) return null;

  const baseline = bindings.find((b) => b.role === "baseline");
  const sideA = baseline ?? bindings[0];

  const proof = bindings.find((b) => b.id !== sideA.id && b.role === "proof");
  const verification = bindings.find((b) => b.id !== sideA.id && b.role === "verification");
  const fallback = bindings.find((b) => b.id !== sideA.id);
  const sideB = proof ?? verification ?? fallback;

  if (!sideB) return null;
  return [sideA.id, sideB.id];
}

export function formatSignedByteDelta(delta: number): string {
  if (delta === 0) return "0 B";
  const sign = delta > 0 ? "+" : "-";
  const abs = Math.abs(delta);
  if (abs < 1024) return `${sign}${abs} B`;
  if (abs < 1024 * 1024) return `${sign}${(abs / 1024).toFixed(1)} KB`;
  return `${sign}${(abs / (1024 * 1024)).toFixed(1)} MB`;
}
