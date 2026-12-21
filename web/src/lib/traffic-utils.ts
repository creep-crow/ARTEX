export type CurlShellMode = "posix" | "powershell";

// Matches the inline cutoff in traffic/traffic.go (256 KiB). Spilled binary or
// oversized bodies warn the user instead of flooding the system clipboard.
export const MAX_CURL_INLINE_BYTES = 256 * 1024;

const BLOB_MARKER_RE = /\n?…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=(\d+)\)\s*$/;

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
}

export function buildCurlCommand(raw: string, options: BuildCurlOptions): string | null {
  const parsed = parseRawHttpRequest(raw, options.requestUrl, options.host);
  if (!parsed) return null;

  const isPS = options.shell === "powershell";
  const quote = isPS ? quotePowerShell : quotePosix;
  const cont = isPS ? " `" : " \\";
  const lines: string[] = [];

  const hasBody =
    Boolean(options.binaryPlaceholder) ||
    (options.bodyOverride !== undefined ? Boolean(options.bodyOverride) : Boolean(parsed.body));

  let start = isPS ? "curl.exe" : "curl";
  if (parsed.method !== "GET" || hasBody) {
    start += ` -X ${parsed.method}`;
  }
  start += ` ${quote(parsed.url)}`;
  lines.push(start);

  let urlHost = "";
  try {
    urlHost = new URL(parsed.url).host.toLowerCase();
  } catch {
    // Non-standard URL: keep Host header as-is.
  }

  for (const h of parsed.headers) {
    const lower = h.name.toLowerCase();
    // Skip Content-Length so cURL computes it cleanly from the actual payload.
    if (lower === "content-length") continue;
    // Skip redundant Host header when it matches the URL authority verbatim.
    if (lower === "host" && urlHost && h.value.toLowerCase() === urlHost) continue;
    lines.push(`  -H ${quote(`${h.name}: ${h.value}`)}`);
  }

  if (options.binaryPlaceholder) {
    lines.push(`  --data-binary ${quote(`@${options.binaryPlaceholder}`)}`);
  } else {
    const body = options.bodyOverride !== undefined ? (options.bodyOverride ?? "") : parsed.body;
    if (body.length > 0) {
      lines.push(`  --data-raw ${quote(body)}`);
    }
  }

  return lines.join(`${cont}\n`);
}

/**
 * Recalculates UTF-8 byte length of the HTTP body and updates or inserts the
 * Content-Length header. Skips rewriting while a spilled `@blob` marker is
 * still present so the real server-side blob length isn't clobbered.
 */
export function syncContentLength(raw: string): { text: string; delta: number } {
  if (!raw.trim()) return { text: raw, delta: 0 };
  const crlf = raw.includes("\r\n");
  const nl = crlf ? "\r\n" : "\n";
  const sep = `${nl}${nl}`;
  const sepIdx = raw.indexOf(sep);
  if (sepIdx < 0) return { text: raw, delta: 0 };

  const head = raw.slice(0, sepIdx);
  const body = raw.slice(sepIdx + sep.length);
  if (extractBlobMarker(body)) {
    return { text: raw, delta: 0 };
  }

  const byteLen = new TextEncoder().encode(body).length;
  const lines = head.split(nl);
  if (lines.length === 0) return { text: raw, delta: 0 };

  const clIdx = lines.findIndex((line, i) => i > 0 && /^content-length\s*:/i.test(line));
  let nextHead: string;
  if (clIdx >= 0) {
    const existing = lines[clIdx];
    const colon = existing.indexOf(":");
    const headerName = colon > 0 ? existing.slice(0, colon) : "Content-Length";
    lines[clIdx] = `${headerName}: ${byteLen}`;
    nextHead = lines.join(nl);
  } else if (byteLen > 0) {
    lines.push(`Content-Length: ${byteLen}`);
    nextHead = lines.join(nl);
  } else {
    return { text: raw, delta: 0 };
  }

  const next = `${nextHead}${sep}${body}`;
  return { text: next, delta: nextHead.length - head.length };
}
