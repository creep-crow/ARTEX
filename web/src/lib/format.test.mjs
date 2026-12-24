import { formatBytes, formatDurationMs, formatDurationSec, formatTimestamp, formatTokens } from "./format.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("formatTokens handles zero, negative, and adaptive k/M thresholds by default", () => {
  assert.equal(formatTokens(0), "0");
  assert.equal(formatTokens(-42), "-42");
  assert.equal(formatTokens(999), "999");
  assert.equal(formatTokens(1000), "1.0k");
  assert.equal(formatTokens(1234), "1.2k");
  assert.equal(formatTokens(9999), "10.0k");
  assert.equal(formatTokens(10_000), "10k");
  assert.equal(formatTokens(999_999), "1000k");
  assert.equal(formatTokens(1_000_000), "1.0M");
  assert.equal(formatTokens(2_500_000), "2.5M");
  assert.equal(formatTokens(9_999_999), "10.0M");
  assert.equal(formatTokens(10_000_000), "10M");
});

test("formatTokens supports fixed decimals and k-only maxUnit", () => {
  assert.equal(formatTokens(10_000, { decimals: "fixed" }), "10.0k");
  assert.equal(formatTokens(10_000_000, { decimals: "fixed" }), "10.0M");
  assert.equal(formatTokens(999, { maxUnit: "k", decimals: "fixed" }), "999");
  assert.equal(formatTokens(1500, { maxUnit: "k", decimals: "fixed" }), "1.5k");
  assert.equal(formatTokens(1_000_000, { maxUnit: "k", decimals: "fixed" }), "1000.0k");
  assert.equal(formatTokens(1_500_000, { maxUnit: "k", decimals: "adaptive" }), "1500k");
});

test("formatBytes handles zero, negative, nullish, non-finite, and unit thresholds", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(-5), "-5 B");
  assert.equal(formatBytes(null), "0 B");
  assert.equal(formatBytes(undefined), "0 B");
  assert.equal(formatBytes(Number.NaN), "0 B");
  assert.equal(formatBytes(Number.POSITIVE_INFINITY), "0 B");

  assert.equal(formatBytes(1023), "1023 B");
  assert.equal(formatBytes(1024), "1.0 KB");
  assert.equal(formatBytes(1536), "1.5 KB");
  assert.equal(formatBytes(1024 ** 2 - 1), "1024.0 KB");
  assert.equal(formatBytes(1024 ** 2), "1.0 MB");
  assert.equal(formatBytes(1024 ** 3), "1024.0 MB");
  assert.equal(formatBytes(1024 ** 3, { maxUnit: "GB" }), "1.0 GB");
  assert.equal(formatBytes(2.5 * 1024 ** 3, { maxUnit: "GB" }), "2.5 GB");
});

test("formatBytes applies zeroFallback for nullish, non-finite, zero, and negative inputs", () => {
  for (const input of [null, undefined, Number.NaN, Number.POSITIVE_INFINITY, 0, -1]) {
    assert.equal(formatBytes(input, { zeroFallback: "—" }), "—");
    assert.equal(formatBytes(input, { maxUnit: "GB", zeroFallback: "" }), "");
    assert.equal(formatBytes(input, { maxUnit: "GB", zeroFallback: "0 B" }), "0 B");
  }
  assert.equal(formatBytes(512, { maxUnit: "GB", zeroFallback: "—" }), "512 B");
});

test("formatDurationMs formats sub-second, seconds, minutes, hours, and negative values", () => {
  assert.equal(formatDurationMs(-500), "-1s");
  assert.equal(formatDurationMs(0), "0s");
  assert.equal(formatDurationMs(999), "0s");
  assert.equal(formatDurationMs(59_999), "59s");
  assert.equal(formatDurationMs(60_000), "1m00s");
  assert.equal(formatDurationMs(90_000), "1m30s");
  assert.equal(formatDurationMs(3_599_000), "59m59s");
  assert.equal(formatDurationMs(3_600_000), "1h00m");
  assert.equal(formatDurationMs(3_660_000), "1h01m");
  assert.equal(formatDurationMs(7_500_000), "2h05m");
});

test("formatDurationSec formats zero, negative, seconds, minutes, hours, and days", () => {
  assert.equal(formatDurationSec(-10), "—");
  assert.equal(formatDurationSec(0), "—");
  assert.equal(formatDurationSec(1), "1s");
  assert.equal(formatDurationSec(59), "59s");
  assert.equal(formatDurationSec(60), "1m 0s");
  assert.equal(formatDurationSec(90), "1m 30s");
  assert.equal(formatDurationSec(3600), "1h 0m");
  assert.equal(formatDurationSec(3665), "1h 1m");
  assert.equal(formatDurationSec(86_400), "1d 0h");
  assert.equal(formatDurationSec(93_600), "1d 2h");
});

test("formatTimestamp matches every style preset", () => {
  const iso = "2026-09-10T07:08:09Z";
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, "0");

  assert.equal(
    formatTimestamp(iso),
    d.toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }),
  );
  assert.equal(
    formatTimestamp(iso, { style: "zh-short" }),
    d.toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
  );
  assert.equal(
    formatTimestamp(d.getTime(), { style: "zh-year-short" }),
    d.toLocaleString("zh-CN", {
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
  );
  assert.equal(formatTimestamp(iso, { style: "zh-full" }), d.toLocaleString("zh-CN"));
  assert.equal(formatTimestamp(iso, { style: "zh-full-24h" }), d.toLocaleString("zh-CN", { hour12: false }));
  assert.equal(
    formatTimestamp(iso, { style: "iso-local-sec" }),
    `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`,
  );
  assert.equal(
    formatTimestamp(Math.floor(d.getTime() / 1000), { style: "compact-local", unit: "s" }),
    `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`,
  );
  assert.equal(formatTimestamp(iso, { style: "locale" }), d.toLocaleString());
});

test("formatTimestamp handles empty, unit-s zero/negative, ms zero, and invalid dates", () => {
  assert.equal(formatTimestamp(undefined), "—");
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp(""), "—");
  assert.equal(formatTimestamp(undefined, { style: "zh-short", emptyFallback: "从未调用" }), "从未调用");
  assert.equal(formatTimestamp("", { style: "iso-local-sec", emptyFallback: "", invalidFallback: "" }), "");

  // Unix seconds treat <= 0 as empty
  assert.equal(formatTimestamp(0, { style: "compact-local", unit: "s" }), "—");
  assert.equal(formatTimestamp(-100, { style: "compact-local", unit: "s" }), "—");
  assert.equal(formatTimestamp(Number.NaN, { style: "compact-local", unit: "s" }), "—");

  // Milliseconds treat 0 as epoch start
  assert.equal(
    formatTimestamp(0, { style: "zh-year-short", unit: "ms" }),
    new Date(0).toLocaleString("zh-CN", {
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
  );

  // Invalid date fallbacks
  assert.equal(formatTimestamp("not-a-date"), "—");
  assert.equal(formatTimestamp("not-a-date", { style: "iso-local-sec", invalidFallback: "" }), "");
  assert.equal(formatTimestamp("not-a-date", { style: "zh-full-24h", invalidFallback: "raw" }), "not-a-date");
  assert.equal(formatTimestamp(Number.NaN, { style: "zh-full-24h", invalidFallback: "raw" }), "NaN");
});

test("formatTimestamp audit-tz renders 4-digit year, numeric UTC offset, and matches equivalent instants", () => {
  const plusEight = "2026-12-22T10:15:00+08:00";
  const utc = "2026-12-22T02:15:00Z";
  const formattedPlusEight = formatTimestamp(plusEight, { style: "audit-tz" });
  const formattedUtc = formatTimestamp(utc, { style: "audit-tz" });

  assert.match(formattedPlusEight, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{2}:\d{2}$/);
  assert.equal(formattedPlusEight, formattedUtc);

  const d = new Date(utc);
  const p = (n) => String(n).padStart(2, "0");
  const offsetMinutes = -d.getTimezoneOffset();
  const sign = offsetMinutes >= 0 ? "+" : "-";
  const absMinutes = Math.abs(offsetMinutes);
  const expectedOffset = `${sign}${p(Math.floor(absMinutes / 60))}:${p(absMinutes % 60)}`;
  assert.equal(
    formattedUtc,
    `${String(d.getFullYear()).padStart(4, "0")}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${expectedOffset}`,
  );

  // Fallbacks for pending/empty and invalid timestamps
  assert.equal(formatTimestamp(null, { style: "audit-tz", emptyFallback: "—" }), "—");
  assert.equal(formatTimestamp("", { style: "audit-tz", emptyFallback: "—" }), "—");
  assert.equal(formatTimestamp("not-a-date", { style: "audit-tz", invalidFallback: "raw" }), "not-a-date");
});
