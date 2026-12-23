export type CurlShellMode = "posix" | "powershell";

// Matches the inline cutoff in traffic/traffic.go (256 KiB). Spilled binary or
// oversized bodies warn the user instead of flooding the system clipboard.
export const MAX_CURL_INLINE_BYTES = 256 * 1024;

export const REDACTED_PLACEHOLDER = "[REDACTED]";

const BLOB_MARKER_RE = /\n?…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=(\d+)\)\s*$/;

const RE_PEM_PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const RE_AUTH_SCHEME_VAL = /\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const RE_JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const RE_KNOWN_TOKENS =
  /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g;
const RE_JSON_SECRET_KV =
  /("(?:password|passwd|pwd|pass|secret|client_secret|token_secret|signing_secret|webhook_secret|private_key|api_key|apikey|access_key|access_key_id|secret_access_key|security_token|access_token|refresh_token|id_token|auth_token|token|jwt|bearer|authorization|cookie|set-cookie|set_cookie|session|session_id|sid|csrf|csrf_token|xsrf_token|credential|credentials|signature|sig|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|credit_card|card_number|cvv|ssn)"\s*:\s*)"(?:\\.|[^"\\])*"/gi;
const RE_TEXT_SECRET_KV =
  /\b(password|passwd|pwd|secret|client_secret|private_key|api_key|apikey|access_key|access_key_id|secret_access_key|security_token|access_token|refresh_token|id_token|auth_token|token|jwt|session_id|sid|csrf_token|xsrf_token|signature|sig|sign|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential|ossaccesskeyid|x-oss-signature|x-oss-security-token|q-signature)=([^&\s"'<>]+)/gi;

const EXACT_SENSITIVE_KEYS = new Set([
  "pass",
  "passwd",
  "password",
  "pwd",
  "secret",
  "token",
  "jwt",
  "bearer",
  "auth",
  "authorization",
  "proxyauthorization",
  "cookie",
  "setcookie",
  "session",
  "sessionid",
  "sid",
  "csrf",
  "csrftoken",
  "xsrf",
  "xsrftoken",
  "key",
  "apikey",
  "accesskey",
  "accesskeyid",
  "secretaccesskey",
  "privatekey",
  "securitytoken",
  "credential",
  "credentials",
  "sig",
  "sign",
  "signature",
  "hmac",
  "pin",
  "cvv",
  "ssn",
  "creditcard",
  "cardnumber",
]);

const SENSITIVE_KEY_SUBSTRINGS = [
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "accesskey",
  "privatekey",
  "credential",
  "authorization",
  "cookie",
  "sessionid",
  "signature",
  "creditcard",
  "cardnumber",
  "xamzcredential",
  "xgoogcredential",
  "ossaccesskeyid",
  "qkeytime",
  "qak",
];

function normalizeKey(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function isSensitiveKey(name: string): boolean {
  const norm = normalizeKey(name);
  if (!norm) return false;
  if (EXACT_SENSITIVE_KEYS.has(norm)) return true;
  return SENSITIVE_KEY_SUBSTRINGS.some((sub) => norm.includes(sub));
}

function isSensitiveHeaderName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  if (lower === "authorization" || lower === "proxy-authorization" || lower === "cookie" || lower === "set-cookie") {
    return true;
  }
  return isSensitiveKey(lower);
}

function looksLikeSecretValue(val: string): boolean {
  RE_JWT.lastIndex = 0;
  RE_KNOWN_TOKENS.lastIndex = 0;
  RE_AUTH_SCHEME_VAL.lastIndex = 0;
  return RE_JWT.test(val) || RE_KNOWN_TOKENS.test(val) || RE_AUTH_SCHEME_VAL.test(val);
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value.replaceAll("+", " "));
  } catch {
    return value;
  }
}

function redactQueryString(rawQuery: string): { value: string; changed: boolean } {
  const parts = rawQuery.split("&");
  let changed = false;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : "";
    const key = safeDecodeURIComponent(rawKey);
    const val = eqIdx >= 0 ? safeDecodeURIComponent(rawVal) : "";
    if (isSensitiveKey(key) || (eqIdx >= 0 && looksLikeSecretValue(val))) {
      parts[i] = eqIdx >= 0 ? `${rawKey}=${REDACTED_PLACEHOLDER}` : REDACTED_PLACEHOLDER;
      changed = true;
    }
  }
  return { value: changed ? parts.join("&") : rawQuery, changed };
}

export function redactUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return rawUrl;

  const isAbsolute = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  let target = trimmed;
  let changed = false;

  if (isAbsolute) {
    const schemeEnd = target.indexOf("://") + 3;
    const pathStart = target.indexOf("/", schemeEnd);
    const queryStart = target.indexOf("?", schemeEnd);
    const hashStart = target.indexOf("#", schemeEnd);
    const authorityEnd = [pathStart, queryStart, hashStart]
      .filter((idx) => idx >= 0)
      .reduce((min, idx) => Math.min(min, idx), target.length);
    const authority = target.slice(schemeEnd, authorityEnd);
    const atIdx = authority.lastIndexOf("@");
    if (atIdx >= 0) {
      target = `${target.slice(0, schemeEnd)}${REDACTED_PLACEHOLDER}@${authority.slice(atIdx + 1)}${target.slice(authorityEnd)}`;
      changed = true;
    }
  }

  let hash = "";
  const hashIdx = target.indexOf("#");
  if (hashIdx >= 0) {
    hash = target.slice(hashIdx + 1);
    target = target.slice(0, hashIdx);
  }

  let query = "";
  const queryIdx = target.indexOf("?");
  if (queryIdx >= 0) {
    query = target.slice(queryIdx + 1);
    target = target.slice(0, queryIdx);
  }

  if (query) {
    const rq = redactQueryString(query);
    if (rq.changed) {
      query = rq.value;
      changed = true;
    }
  }
  if (hash) {
    const rh = redactQueryString(hash);
    if (rh.changed) {
      hash = rh.value;
      changed = true;
    } else if (looksLikeSecretValue(hash)) {
      hash = REDACTED_PLACEHOLDER;
      changed = true;
    }
  }

  if (!changed) return rawUrl;
  let result = target;
  if (queryIdx >= 0) result += `?${query}`;
  if (hashIdx >= 0) result += `#${hash}`;
  return result;
}

function redactCookieHeader(value: string): string {
  if (!value.trim()) return "";
  return value
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const eqIdx = part.indexOf("=");
      if (eqIdx > 0) {
        const key = part.slice(0, eqIdx).trim();
        if (key) return `${key}=${REDACTED_PLACEHOLDER}`;
      }
      return REDACTED_PLACEHOLDER;
    })
    .join("; ");
}

function redactSetCookieHeader(value: string): string {
  if (!value.trim()) return "";
  return value
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part, idx) => {
      if (idx > 0) return part;
      const eqIdx = part.indexOf("=");
      if (eqIdx > 0) {
        const key = part.slice(0, eqIdx).trim();
        if (key) return `${key}=${REDACTED_PLACEHOLDER}`;
      }
      return REDACTED_PLACEHOLDER;
    })
    .join("; ");
}

export function redactHeaderValue(name: string, value: string): string {
  const lower = name.trim().toLowerCase();
  if (lower === "authorization" || lower === "proxy-authorization") {
    const trimmed = value.trim();
    if (!trimmed) return "";
    const spaceIdx = trimmed.indexOf(" ");
    if (spaceIdx > 0 && trimmed.slice(spaceIdx + 1).trim()) {
      return `${trimmed.slice(0, spaceIdx)} ${REDACTED_PLACEHOLDER}`;
    }
    return REDACTED_PLACEHOLDER;
  }
  if (lower === "cookie") return redactCookieHeader(value);
  if (lower === "set-cookie") return redactSetCookieHeader(value);
  if (lower === "location" || lower === "referer" || lower === "referrer") {
    return redactUrl(value);
  }
  if (isSensitiveHeaderName(lower)) {
    return value.trim() ? REDACTED_PLACEHOLDER : "";
  }
  return redactTextPatterns(value);
}

export function redactTextPatterns(text: string): string {
  if (!text) return text;
  return text
    .replace(RE_PEM_PRIVATE_KEY, REDACTED_PLACEHOLDER)
    .replace(RE_AUTH_SCHEME_VAL, `$1 ${REDACTED_PLACEHOLDER}`)
    .replace(RE_JWT, REDACTED_PLACEHOLDER)
    .replace(RE_KNOWN_TOKENS, REDACTED_PLACEHOLDER)
    .replace(RE_JSON_SECRET_KV, `$1"${REDACTED_PLACEHOLDER}"`)
    .replace(RE_TEXT_SECRET_KV, `$1=${REDACTED_PLACEHOLDER}`);
}

const MAX_REDACT_JSON_DEPTH = 512;

type RedactJsonTokenKind =
  | "lbrace"
  | "rbrace"
  | "lbracket"
  | "rbracket"
  | "colon"
  | "comma"
  | "string"
  | "number"
  | "literal";

interface RedactJsonToken {
  kind: RedactJsonTokenKind;
  start: number;
  end: number;
}

function isJsonHexDigit(code: number): boolean {
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x46) || (code >= 0x61 && code <= 0x66);
}

function tokenizeJsonSpans(input: string): RedactJsonToken[] | null {
  const tokens: RedactJsonToken[] = [];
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

function redactJsonBodyLossless(body: string): string | null {
  const tokens = tokenizeJsonSpans(body);
  if (!tokens || tokens.length === 0) return null;

  const replacements: Array<{ start: number; end: number; replacement: string }> = [];
  const redactedJsonString = JSON.stringify(REDACTED_PLACEHOLDER);
  let pos = 0;

  const parseValue = (depth: number, collect: boolean): { start: number; end: number } | null => {
    if (depth > MAX_REDACT_JSON_DEPTH || pos >= tokens.length) return null;
    const tok = tokens[pos];

    if (tok.kind === "lbrace") {
      const start = tok.start;
      pos += 1;
      if (pos < tokens.length && tokens[pos].kind === "rbrace") {
        const end = tokens[pos].end;
        pos += 1;
        return { start, end };
      }
      while (true) {
        if (pos >= tokens.length || tokens[pos].kind !== "string") return null;
        const keyTok = tokens[pos];
        pos += 1;

        if (pos >= tokens.length || tokens[pos].kind !== "colon") return null;
        pos += 1;

        let decodedKey: string;
        try {
          decodedKey = JSON.parse(body.slice(keyTok.start, keyTok.end)) as string;
        } catch {
          return null;
        }

        const sensitive = collect && isSensitiveKey(decodedKey);
        const valTokIdx = pos;
        const valSpan = parseValue(depth + 1, collect && !sensitive);
        if (!valSpan) return null;

        if (sensitive) {
          const firstTok = tokens[valTokIdx];
          const isNull = firstTok.kind === "literal" && body.slice(firstTok.start, firstTok.end) === "null";
          let isEmptyString = false;
          if (firstTok.kind === "string") {
            try {
              isEmptyString = (JSON.parse(body.slice(firstTok.start, firstTok.end)) as string) === "";
            } catch {
              return null;
            }
          }
          if (!isNull && !isEmptyString) {
            replacements.push({ start: valSpan.start, end: valSpan.end, replacement: redactedJsonString });
          }
        }

        if (pos < tokens.length && tokens[pos].kind === "comma") {
          pos += 1;
          continue;
        }
        break;
      }
      if (pos >= tokens.length || tokens[pos].kind !== "rbrace") return null;
      const end = tokens[pos].end;
      pos += 1;
      return { start, end };
    }

    if (tok.kind === "lbracket") {
      const start = tok.start;
      pos += 1;
      if (pos < tokens.length && tokens[pos].kind === "rbracket") {
        const end = tokens[pos].end;
        pos += 1;
        return { start, end };
      }
      while (true) {
        if (!parseValue(depth + 1, collect)) return null;
        if (pos < tokens.length && tokens[pos].kind === "comma") {
          pos += 1;
          continue;
        }
        break;
      }
      if (pos >= tokens.length || tokens[pos].kind !== "rbracket") return null;
      const end = tokens[pos].end;
      pos += 1;
      return { start, end };
    }

    if (tok.kind === "string") {
      pos += 1;
      if (collect) {
        let decoded: string;
        try {
          decoded = JSON.parse(body.slice(tok.start, tok.end)) as string;
        } catch {
          return null;
        }
        if (/^https?:\/\//i.test(decoded)) {
          const ru = redactUrl(decoded);
          if (ru !== decoded) {
            replacements.push({ start: tok.start, end: tok.end, replacement: JSON.stringify(ru) });
            return { start: tok.start, end: tok.end };
          }
        }
        const rt = redactTextPatterns(decoded);
        if (rt !== decoded) {
          replacements.push({ start: tok.start, end: tok.end, replacement: JSON.stringify(rt) });
        }
      }
      return { start: tok.start, end: tok.end };
    }

    if (tok.kind === "number" || tok.kind === "literal") {
      pos += 1;
      return { start: tok.start, end: tok.end };
    }

    return null;
  };

  if (!parseValue(0, true) || pos !== tokens.length) return null;
  if (replacements.length === 0) return body;

  const chunks: string[] = [];
  let cursor = 0;
  for (const r of replacements) {
    chunks.push(body.slice(cursor, r.start), r.replacement);
    cursor = r.end;
  }
  chunks.push(body.slice(cursor));
  return chunks.join("");
}

export function redactBody(body: string, contentType?: string): string {
  if (!body) return body;
  const ct = (contentType ?? "").toLowerCase();
  const trimmed = body.trim();

  if (ct.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const redacted = redactJsonBodyLossless(body);
    if (redacted !== null) {
      return redacted;
    }
    // Fall through to text pattern redaction for truncated or non-JSON bodies.
  }

  if (ct.includes("application/x-www-form-urlencoded")) {
    const rq = redactQueryString(body);
    return rq.changed ? rq.value : redactTextPatterns(body);
  }

  return redactTextPatterns(body);
}

/**
 * Redacts credentials, cookies, signed URLs, and sensitive bodies from a raw
 * HTTP request or response packet before copying to the clipboard.
 */
export function redactRawHttpPacket(raw: string): string {
  if (!raw) return raw;
  const crlf = raw.includes("\r\n");
  const nl = crlf ? "\r\n" : "\n";
  const normalized = raw.replaceAll("\r\n", "\n");
  const sepIdx = normalized.indexOf("\n\n");
  const headPart = sepIdx >= 0 ? normalized.slice(0, sepIdx) : normalized;
  const bodyPart = sepIdx >= 0 ? normalized.slice(sepIdx + 2) : "";

  const lines = headPart.split("\n");
  let contentType = "";
  if (lines.length > 0) {
    const reqMatch = /^([A-Z]+)(\s+)(\S+)(\s+HTTP\/\S+)?$/i.exec(lines[0].trim());
    if (reqMatch) {
      const redactedTarget = redactUrl(reqMatch[3]);
      lines[0] = `${reqMatch[1]}${reqMatch[2]}${redactedTarget}${reqMatch[4] ?? ""}`;
    }
  }

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon);
    const val = line.slice(colon + 1).trim();
    if (name.trim().toLowerCase() === "content-type") {
      contentType = val;
    }
    const redactedVal = redactHeaderValue(name, val);
    lines[i] = `${name}: ${redactedVal}`;
  }

  let redactedBody = bodyPart;
  if (bodyPart) {
    const markerMatch = BLOB_MARKER_RE.exec(bodyPart);
    if (markerMatch) {
      const preview = bodyPart.slice(0, markerMatch.index);
      redactedBody = `${redactBody(preview, contentType)}${markerMatch[0]}`;
    } else {
      redactedBody = redactBody(bodyPart, contentType);
    }
  }

  const joinedHead = lines.join(nl);
  if (sepIdx < 0) return joinedHead;
  return `${joinedHead}${nl}${nl}${crlf ? redactedBody.replaceAll("\n", "\r\n") : redactedBody}`;
}

export interface BlobMarker {
  hash: string;
  length: number;
}

export interface ParsedRawHttpRequest {
  method: string;
  target: string;
  proto: string;
  headers: Array<{ name: string; value: string }>;
  body: string;
  url: string;
  blob: BlobMarker | null;
}

export function extractBlobMarker(raw: string): BlobMarker | null {
  const match = BLOB_MARKER_RE.exec(raw);
  if (!match) return null;
  return { hash: match[1], length: Number(match[2]) };
}

export function isRequestPacket(raw: string): boolean {
  const firstLine = raw.replaceAll("\r\n", "\n").split("\n", 1)[0]?.trim() ?? "";
  return /^[A-Z]+\s+\S+\s+HTTP\/\S+$/i.test(firstLine);
}

export function parseRawHttpRequest(
  raw: string,
  fallbackUrl?: string,
  fallbackHost?: string,
): ParsedRawHttpRequest | null {
  const normalized = raw.replaceAll("\r\n", "\n");
  const sepIdx = normalized.indexOf("\n\n");
  const headPart = sepIdx >= 0 ? normalized.slice(0, sepIdx) : normalized;
  const bodyPart = sepIdx >= 0 ? normalized.slice(sepIdx + 2) : "";

  const lines = headPart.split("\n");
  const startLine = lines[0]?.trim() ?? "";
  const startMatch = /^([A-Z]+)\s+(\S+)(?:\s+(HTTP\/\S+))?$/i.exec(startLine);
  if (!startMatch) return null;

  const method = startMatch[1].toUpperCase();
  const target = startMatch[2];
  const proto = startMatch[3] ?? "HTTP/1.1";

  const headers: Array<{ name: string; value: string }> = [];
  let hostHeader = "";
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim()) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (!name) continue;
    if (name.toLowerCase() === "host" && value) hostHeader = value;
    headers.push({ name, value });
  }

  const url = reconstructRequestUrl(target, hostHeader, fallbackUrl, fallbackHost);
  const blob = extractBlobMarker(bodyPart);

  return { method, target, proto, headers, body: bodyPart, url, blob };
}

function reconstructRequestUrl(
  target: string,
  hostHeader: string,
  fallbackUrl?: string,
  fallbackHost?: string,
): string {
  if (/^https?:\/\//i.test(target)) return target;

  let scheme = "https";
  let fallbackParsedHost = "";
  if (fallbackUrl) {
    try {
      const parsed = new URL(fallbackUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        scheme = parsed.protocol.slice(0, -1);
      }
      fallbackParsedHost = parsed.host;
    } catch {
      // Ignore malformed fallback URL and continue with Host header / fallbackHost.
    }
  }

  const host = hostHeader || fallbackParsedHost || (fallbackHost ?? "").trim();
  if (!host) return target;
  if (!fallbackUrl && host.endsWith(":80")) scheme = "http";
  const path = target.startsWith("/") ? target : `/${target}`;
  return `${scheme}://${host}${path}`;
}

export function isLikelyBinary(bytes: Uint8Array, contentType?: string): boolean {
  const ct = (contentType ?? "").toLowerCase();
  if (
    ct.startsWith("image/") ||
    ct.startsWith("audio/") ||
    ct.startsWith("video/") ||
    ct.includes("octet-stream") ||
    ct.includes("application/zip") ||
    ct.includes("application/gzip") ||
    ct.includes("application/pdf") ||
    ct.includes("application/protobuf")
  ) {
    return true;
  }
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

export function quotePosix(value: string): string {
  if (/[\r\n\0]/.test(value)) {
    const escaped = value
      .replaceAll("\\", "\\\\")
      .replaceAll("'", "\\'")
      .replaceAll("\r", "\\r")
      .replaceAll("\n", "\\n")
      .replaceAll("\t", "\\t");
    return `$'${escaped}'`;
  }
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

export function quotePowerShell(value: string): string {
  if (/[\r\n]/.test(value)) {
    const escaped = value
      .replaceAll("`", "``")
      .replaceAll('"', '`"')
      .replaceAll("$", "`$")
      .replaceAll("\r", "`r")
      .replaceAll("\n", "`n");
    return `"${escaped}"`;
  }
  return `'${value.replaceAll("'", "''")}'`;
}

export interface BuildCurlOptions {
  shell: CurlShellMode;
  requestUrl?: string;
  host?: string;
  bodyOverride?: string | null;
  binaryPlaceholder?: string;
  /** Redact credentials, cookies, signed URLs, and sensitive bodies by default. */
  redact?: boolean;
}

export function buildCurlCommand(raw: string, options: BuildCurlOptions): string | null {
  const parsed = parseRawHttpRequest(raw, options.requestUrl, options.host);
  if (!parsed) return null;

  const shouldRedact = options.redact !== false;
  const isPS = options.shell === "powershell";
  const quote = isPS ? quotePowerShell : quotePosix;
  const cont = isPS ? " `" : " \\";
  const lines: string[] = [];

  const finalUrl = shouldRedact ? redactUrl(parsed.url) : parsed.url;
  const contentType = parsed.headers.find((h) => h.name.toLowerCase() === "content-type")?.value ?? "";

  const hasBody =
    Boolean(options.binaryPlaceholder) ||
    (options.bodyOverride !== undefined ? Boolean(options.bodyOverride) : Boolean(parsed.body));

  let start = isPS ? "curl.exe" : "curl";
  if (parsed.method !== "GET" || hasBody) {
    start += ` -X ${parsed.method}`;
  }
  start += ` ${quote(finalUrl)}`;
  lines.push(start);

  let urlHost = "";
  try {
    urlHost = new URL(finalUrl).host.toLowerCase();
  } catch {
    // Non-standard URL: keep Host header as-is.
  }

  for (const h of parsed.headers) {
    const lower = h.name.toLowerCase();
    // Skip Content-Length so cURL computes it cleanly from the actual payload.
    if (lower === "content-length") continue;
    // Skip redundant Host header when it matches the URL authority verbatim.
    if (lower === "host" && urlHost && h.value.toLowerCase() === urlHost) continue;
    const headerVal = shouldRedact ? redactHeaderValue(h.name, h.value) : h.value;
    lines.push(`  -H ${quote(`${h.name}: ${headerVal}`)}`);
  }

  if (options.binaryPlaceholder) {
    lines.push(`  --data-binary ${quote(`@${options.binaryPlaceholder}`)}`);
  } else {
    const rawBody = options.bodyOverride !== undefined ? (options.bodyOverride ?? "") : parsed.body;
    const finalBody = shouldRedact ? redactBody(rawBody, contentType) : rawBody;
    if (finalBody.length > 0) {
      lines.push(`  --data-raw ${quote(finalBody)}`);
    }
  }

  return lines.join(`${cont}\n`);
}
