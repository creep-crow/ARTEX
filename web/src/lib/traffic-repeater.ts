import type { RepeaterHistoryEntry, RepeaterTab } from "@/lib/types";

export interface ParsedTargetAddress {
  host: string;
  port: number;
}

export function defaultPortForScheme(scheme: "http" | "https"): number {
  return scheme === "http" ? 80 : 443;
}

export function formatRepeaterTarget(host: string, port: number, scheme: "http" | "https"): string {
  const cleanHost = host.trim();
  if (!cleanHost) return "";
  const effectivePort = port > 0 ? port : defaultPortForScheme(scheme);
  if (cleanHost.includes(":") && !cleanHost.startsWith("[")) {
    return `[${cleanHost}]:${effectivePort}`;
  }
  return `${cleanHost}:${effectivePort}`;
}

export function parseRepeaterTarget(input: string, scheme: "http" | "https"): ParsedTargetAddress {
  const trimmed = input.trim();
  const fallbackPort = defaultPortForScheme(scheme);
  if (!trimmed) {
    return { host: "", port: fallbackPort };
  }
  // Handle IPv6 bracket notation: [::1]:8080 or [::1]
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 1) {
      const host = trimmed.slice(1, closeIdx);
      const rest = trimmed.slice(closeIdx + 1);
      if (rest.startsWith(":")) {
        const parsed = Number.parseInt(rest.slice(1), 10);
        if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
          return { host, port: parsed };
        }
      }
      return { host, port: fallbackPort };
    }
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && trimmed.indexOf(":") === lastColon) {
    const host = trimmed.slice(0, lastColon).trim();
    const portStr = trimmed.slice(lastColon + 1).trim();
    const parsed = Number.parseInt(portStr, 10);
    if (/^\d+$/.test(portStr) && parsed >= 1 && parsed <= 65535) {
      return { host, port: parsed };
    }
  }
  return { host: trimmed, port: fallbackPort };
}

export function extractMethodFromRawRequest(raw: string): string {
  const firstLine = raw.split(/\r?\n/, 1)[0]?.trim() ?? "";
  const token = firstLine.split(/\s+/, 1)[0]?.toUpperCase() ?? "";
  if (/^[A-Z][A-Z0-9_-]{0,15}$/.test(token)) {
    return token;
  }
  return "GET";
}

export function extractPathFromRawRequest(raw: string): string {
  const firstLine = raw.split(/\r?\n/, 1)[0]?.trim() ?? "";
  const parts = firstLine.split(/\s+/);
  if (parts.length >= 2 && parts[1]) {
    try {
      if (parts[1].startsWith("http://") || parts[1].startsWith("https://")) {
        const u = new URL(parts[1]);
        return `${u.pathname}${u.search}` || "/";
      }
    } catch {
      // fall through
    }
    return parts[1];
  }
  return "/";
}

export function countLines(text: string): number {
  if (!text) return 1;
  return text.split("\n").length;
}

export function buildRepeaterComparePair(
  history: RepeaterHistoryEntry[],
  selectedId: number | null,
): [RepeaterHistoryEntry, RepeaterHistoryEntry] | null {
  if (history.length < 2) return null;
  const activeIdx = selectedId !== null ? history.findIndex((item) => item.id === selectedId) : 0;
  const rightIdx = activeIdx >= 0 ? activeIdx : 0;
  // Compare previous send (older, index + 1) vs current send (newer, rightIdx),
  // or if oldest is selected, compare oldest vs newest.
  const leftIdx = rightIdx + 1 < history.length ? rightIdx + 1 : 0;
  if (leftIdx === rightIdx) {
    return [history[1], history[0]];
  }
  return [history[leftIdx], history[rightIdx]];
}

export function resolveActiveRepeaterTab(tabs: RepeaterTab[], preferredId: number | null): RepeaterTab | null {
  if (tabs.length === 0) return null;
  if (preferredId !== null) {
    const found = tabs.find((t) => t.id === preferredId);
    if (found) return found;
  }
  return tabs[0];
}
