export interface FormatTokensOptions {
  /** Maximum unit tier: "M" (default) formats >= 1_000_000 as M, "k" stops at k. */
  maxUnit?: "k" | "M";
  /**
   * Decimal rounding behavior for scaled units:
   * - "adaptive" (default): 0 decimals at >= 10 of the current unit (>= 10_000 for k, >= 10_000_000 for M), else 1 decimal.
   * - "fixed": always 1 decimal place for scaled units.
   */
  decimals?: "adaptive" | "fixed";
}

export function formatTokens(n: number, options: FormatTokensOptions = {}): string {
  const { maxUnit = "M", decimals = "adaptive" } = options;
  if (maxUnit === "M" && n >= 1_000_000) {
    const digits = decimals === "adaptive" && n >= 10_000_000 ? 0 : 1;
    return `${(n / 1_000_000).toFixed(digits)}M`;
  }
  if (n >= 1000) {
    const digits = decimals === "adaptive" && n >= 10_000 ? 0 : 1;
    return `${(n / 1000).toFixed(digits)}k`;
  }
  return String(n);
}

export interface FormatBytesOptions {
  /** Maximum unit tier: "MB" (default) or "GB". */
  maxUnit?: "MB" | "GB";
  /**
   * Fallback returned when bytes is nullish, non-finite, or <= 0.
   * When omitted, finite values <= 0 format directly as `${bytes} B` and nullish/non-finite values return "0 B".
   */
  zeroFallback?: string;
}

const KB = 1024;
const MB = KB * 1024;
const GB = MB * 1024;

export function formatBytes(bytes: number | null | undefined, options: FormatBytesOptions = {}): string {
  const { maxUnit = "MB", zeroFallback } = options;
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) {
    if (zeroFallback !== undefined) return zeroFallback;
    if (bytes == null || !Number.isFinite(bytes)) return "0 B";
    return `${bytes} B`;
  }
  if (maxUnit === "GB" && bytes >= GB) {
    return `${(bytes / GB).toFixed(1)} GB`;
  }
  if (bytes >= MB) {
    return `${(bytes / MB).toFixed(1)} MB`;
  }
  if (bytes >= KB) {
    return `${(bytes / KB).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

export function formatDurationMs(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, "0")}m`;
}

export function formatDurationSec(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export type TimestampStyle =
  | "zh-short-sec"
  | "zh-short"
  | "zh-year-short"
  | "zh-full"
  | "zh-full-24h"
  | "iso-local-sec"
  | "audit-tz"
  | "compact-local"
  | "locale";

export interface FormatTimestampOptions {
  /** Output style preset. Defaults to "zh-short-sec". */
  style?: TimestampStyle;
  /** Numeric input unit: "ms" (default) or "s" (unix seconds, where <= 0 is treated as empty). */
  unit?: "ms" | "s";
  /** Returned when value is nullish, empty string, or (for unit="s") <= 0 / non-finite. Defaults to "—". */
  emptyFallback?: string;
  /**
   * Returned when Date parsing yields Invalid Date.
   * Pass "raw" to return String(value), or any literal string. Defaults to emptyFallback.
   */
  invalidFallback?: string | "raw";
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function formatUtcOffset(date: Date): string {
  const offsetMinutes = -date.getTimezoneOffset();
  const sign = offsetMinutes >= 0 ? "+" : "-";
  const absMinutes = Math.abs(offsetMinutes);
  const hours = Math.floor(absMinutes / 60);
  const minutes = absMinutes % 60;
  return `${sign}${pad2(hours)}:${pad2(minutes)}`;
}

export function formatTimestamp(
  value: string | number | null | undefined,
  options: FormatTimestampOptions = {},
): string {
  const { style = "zh-short-sec", unit = "ms", emptyFallback = "—", invalidFallback } = options;

  if (value == null || value === "") {
    return emptyFallback;
  }

  let date: Date;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return invalidFallback === "raw" ? String(value) : (invalidFallback ?? emptyFallback);
    }
    if (unit === "s") {
      if (value <= 0) return emptyFallback;
      date = new Date(value * 1000);
    } else {
      date = new Date(value);
    }
  } else {
    date = new Date(value);
  }

  if (Number.isNaN(date.getTime())) {
    if (invalidFallback === "raw") return String(value);
    return invalidFallback ?? emptyFallback;
  }

  switch (style) {
    case "zh-short-sec":
      return date.toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    case "zh-short":
      return date.toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    case "zh-year-short":
      return date.toLocaleString("zh-CN", {
        year: "2-digit",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    case "zh-full":
      return date.toLocaleString("zh-CN");
    case "zh-full-24h":
      return date.toLocaleString("zh-CN", { hour12: false });
    case "iso-local-sec":
      return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
    case "audit-tz":
      return `${String(date.getFullYear()).padStart(4, "0")}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())} ${formatUtcOffset(date)}`;
    case "compact-local":
      return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
    case "locale":
      return date.toLocaleString();
  }
}
