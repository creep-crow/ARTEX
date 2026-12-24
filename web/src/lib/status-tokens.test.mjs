import { httpStatusTone, statusTextClasses, statusTextTone } from "./status.ts";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "../..");
const SRC_DIR = path.join(WEB_ROOT, "src");
const GLOBALS_CSS = path.join(WEB_ROOT, "src/app/globals.css");
const PRESETS_DIR = path.join(WEB_ROOT, "src/styles/presets");
const BADGE_TSX = path.join(WEB_ROOT, "src/components/ui/badge.tsx");

const BANNED_LOW_CONTRAST_TEXT_RE =
  /(?<![:\w-])(?:text-(?:amber-500|emerald-500|emerald-600|blue-500|red-500|red-600|rose-600|green-600|sky-600|neutral-400)|dark:text-neutral-500|(?:before:)?text-muted-foreground\/\d+)(?![/\w-])/g;

const DECORATIVE_ICON_TAG_RE = /<(?:[A-Z][A-Za-z0-9]*Icon|svg|path|circle|rect|line|polyline|polygon|Background)\b/g;

function stripCommentsPreserveLines(source) {
  return source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (match) => match.replace(/[^\n]/g, " "));
}

function findDecorativeIconTagRanges(source) {
  const ranges = [];
  for (const match of source.matchAll(DECORATIVE_ICON_TAG_RE)) {
    const start = match.index ?? 0;
    let i = start + match[0].length;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === "\\") {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'" || ch === "`") {
        quote = ch;
      } else if (ch === "{") {
        braceDepth += 1;
      } else if (ch === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === ">" && braceDepth === 0) {
        ranges.push([start, i + 1]);
        break;
      }
      i += 1;
    }
  }
  return ranges;
}

function findLowContrastTextViolations(source, relPath) {
  const cleaned = stripCommentsPreserveLines(source);
  const iconRanges = findDecorativeIconTagRanges(cleaned);
  const lines = source.split("\n");
  const violations = [];

  for (const match of cleaned.matchAll(BANNED_LOW_CONTRAST_TEXT_RE)) {
    const idx = match.index ?? 0;
    if (iconRanges.some(([start, end]) => idx >= start && idx < end)) {
      continue;
    }
    const lineNum = cleaned.slice(0, idx).split("\n").length;
    violations.push({
      file: relPath,
      line: lineNum,
      token: match[0],
      snippet: (lines[lineNum - 1] ?? "").trim(),
    });
  }
  return violations;
}

function collectSourceFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectSourceFiles(fullPath));
    } else if (entry.isFile() && /\.(?:ts|tsx)$/.test(entry.name) && !entry.name.includes(".test.")) {
      out.push(fullPath);
    }
  }
  return out;
}

function parseOklch(raw) {
  const match = raw.match(/oklch\(\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*\)/);
  assert.ok(match, `Expected opaque oklch() token, got: ${raw}`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function oklchToLinearSrgb(L, C, H) {
  const hRad = (H * Math.PI) / 180;
  const a = C * Math.cos(hRad);
  const b = C * Math.sin(hRad);

  const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = L - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = L - 0.0894841775 * a - 1.291485548 * b;

  const l = l_ * l_ * l_;
  const m = m_ * m_ * m_;
  const s = s_ * s_ * s_;

  const clamp = (x) => Math.max(0, Math.min(1, x));
  return [
    clamp(+4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
    clamp(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
    clamp(-0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s),
  ];
}

function relativeLuminance([r, g, b]) {
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(oklchA, oklchB) {
  const l1 = relativeLuminance(oklchToLinearSrgb(...parseOklch(oklchA)));
  const l2 = relativeLuminance(oklchToLinearSrgb(...parseOklch(oklchB)));
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

function extractCssVars(css, blockRegex) {
  const match = css.match(blockRegex);
  assert.ok(match, `Could not find CSS block matching ${blockRegex}`);
  const vars = {};
  for (const [, key, value] of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
    vars[key] = value.trim();
  }
  return vars;
}

test("semantic status tokens and theme presets meet WCAG 2.2 SC 1.4.3 (4.5:1) in light and dark modes", () => {
  const globalsCss = fs.readFileSync(GLOBALS_CSS, "utf8");
  const defaultLight = extractCssVars(globalsCss, /:root\s*\{([\s\S]*?)\n\}/);
  const defaultDark = extractCssVars(globalsCss, /\.dark\s*\{([\s\S]*?)\n\}/);

  const presets = [
    { name: "default", light: defaultLight, dark: defaultDark },
    ...fs
      .readdirSync(PRESETS_DIR)
      .filter((f) => f.endsWith(".css"))
      .sort()
      .map((file) => {
        const css = fs.readFileSync(path.join(PRESETS_DIR, file), "utf8");
        const name = file.replace(/\.css$/, "");
        const lightOverrides = extractCssVars(css, /:root\[data-theme-preset="[^"]+"\]\s*\{([\s\S]*?)\n\}/);
        const darkOverrides = extractCssVars(css, /\.dark:root\[data-theme-preset="[^"]+"\]\s*\{([\s\S]*?)\n\}/);
        return {
          name,
          light: { ...defaultLight, ...lightOverrides },
          dark: { ...defaultDark, ...darkOverrides },
        };
      }),
  ];

  const statuses = ["critical", "destructive", "success", "warning", "info"];
  const surfaces = ["--background", "--card", "--muted", "--accent", "--sidebar"];
  for (const preset of presets) {
    for (const [mode, vars] of [
      ["light", preset.light],
      ["dark", preset.dark],
    ]) {
      const label = `${preset.name} (${mode})`;
      for (const surface of surfaces) {
        const mutedContrast = contrastRatio(vars["--muted-foreground"], vars[surface]);
        assert.ok(
          mutedContrast >= 4.5,
          `${label}: --muted-foreground on ${surface} contrast ${mutedContrast.toFixed(2)}:1 < 4.5:1`,
        );
      }

      for (const surface of ["--background", "--card"]) {
        const destContrast = contrastRatio(vars["--destructive"], vars[surface]);
        assert.ok(
          destContrast >= 4.5,
          `${label}: --destructive on ${surface} contrast ${destContrast.toFixed(2)}:1 < 4.5:1`,
        );
      }

      for (const status of statuses) {
        const fg = vars[`--status-${status}-foreground`];
        const bg = vars[`--status-${status}`];
        assert.ok(fg && bg, `${label}: missing --status-${status} or --status-${status}-foreground`);

        const badgeContrast = contrastRatio(fg, bg);
        assert.ok(
          badgeContrast >= 4.5,
          `${label}: --status-${status}-foreground on --status-${status} contrast ${badgeContrast.toFixed(2)}:1 < 4.5:1`,
        );

        for (const surface of surfaces) {
          const textContrast = contrastRatio(fg, vars[surface]);
          assert.ok(
            textContrast >= 4.5,
            `${label}: --status-${status}-foreground on ${surface} contrast ${textContrast.toFixed(2)}:1 < 4.5:1`,
          );
        }
      }
    }
  }
});

test("badge.tsx exposes destructive, success, warning, and info semantic variants", () => {
  const badgeSource = fs.readFileSync(BADGE_TSX, "utf8");
  for (const variant of ["destructive", "success", "warning", "info"]) {
    assert.match(badgeSource, new RegExp(`\\b${variant}:`), `Expected badgeVariants to define "${variant}"`);
    assert.match(
      badgeSource,
      new RegExp(`bg-status-${variant}\\b`),
      `Expected "${variant}" variant to use bg-status-${variant}`,
    );
    assert.match(
      badgeSource,
      new RegExp(`text-status-${variant}-foreground\\b`),
      `Expected "${variant}" variant to use text-status-${variant}-foreground`,
    );
  }
});

test("status.ts exports semantic status text helpers backed by WCAG-compliant tokens", () => {
  assert.deepEqual(statusTextClasses, {
    critical: "text-status-critical-foreground",
    destructive: "text-status-destructive-foreground",
    success: "text-status-success-foreground",
    warning: "text-status-warning-foreground",
    info: "text-status-info-foreground",
    muted: "text-muted-foreground",
  });

  assert.equal(statusTextTone("critical"), "text-status-critical-foreground");
  assert.equal(statusTextTone("destructive"), "text-status-destructive-foreground");
  assert.equal(statusTextTone("success"), "text-status-success-foreground");
  assert.equal(statusTextTone("warning"), "text-status-warning-foreground");
  assert.equal(statusTextTone("info"), "text-status-info-foreground");
  assert.equal(statusTextTone("muted"), "text-muted-foreground");

  assert.equal(httpStatusTone(503), "text-status-destructive-foreground");
  assert.equal(httpStatusTone(500), "text-status-destructive-foreground");
  assert.equal(httpStatusTone(404), "text-status-warning-foreground");
  assert.equal(httpStatusTone(400), "text-status-warning-foreground");
  assert.equal(httpStatusTone(302), "text-status-info-foreground");
  assert.equal(httpStatusTone(300), "text-status-info-foreground");
  assert.equal(httpStatusTone(204), "text-status-success-foreground");
  assert.equal(httpStatusTone(200), "text-status-success-foreground");
  assert.equal(httpStatusTone(101), "text-muted-foreground");
  assert.equal(httpStatusTone(0), "text-muted-foreground");
});

test("static contrast guardrail flags raw low-contrast text utilities and ignores decorative icons", () => {
  const failingFixture = [
    '<span className="text-xs text-amber-500">Missing key</span>',
    '<p className="text-red-500">Validation failed</p>',
    '<span className="text-[10px] text-neutral-400 dark:text-neutral-500">#42</span>',
    'const tone = "text-emerald-600";',
    'const helper = () => "text-blue-500";',
    '<span className="text-rose-600">3</span>',
    '<span className="text-green-600">new</span>',
    '<span className="text-red-600">- 删除</span>',
    '<span className="text-sky-600 dark:text-sky-400">Bash</span>',
    '<span className="text-muted-foreground/75">12</span>',
    '<div className="before:text-muted-foreground/60">code</div>',
  ].join("\n");
  const failing = findLowContrastTextViolations(failingFixture, "fixture.tsx");
  assert.deepEqual(
    failing.map((v) => v.token),
    [
      "text-amber-500",
      "text-red-500",
      "text-neutral-400",
      "dark:text-neutral-500",
      "text-emerald-600",
      "text-blue-500",
      "text-rose-600",
      "text-green-600",
      "text-red-600",
      "text-sky-600",
      "text-muted-foreground/75",
      "before:text-muted-foreground/60",
    ],
  );

  const allowedFixture = [
    '<AlertTriangleIcon className="size-4 text-amber-500" />',
    '<ShieldCheckIcon\n  aria-hidden="true"\n  className="size-4 text-emerald-500"\n/>',
    '<CheckIcon className="size-3.5 text-green-600" />',
    '<LockIcon className="h-7 w-7 text-muted-foreground/40" />',
    '<Background className="text-neutral-400/50 dark:text-neutral-700/60" />',
    '<div className="text-neutral-500 dark:text-neutral-400">Readable</div>',
    '<span className="text-muted-foreground">Opaque muted text</span>',
    "// text-red-500 in a comment is ignored",
  ].join("\n");
  assert.deepEqual(findLowContrastTextViolations(allowedFixture, "allowed.tsx"), []);
});

test("web/src/ contains no banned low-contrast Tailwind text utilities on text elements", () => {
  const violations = [];
  for (const filePath of collectSourceFiles(SRC_DIR)) {
    const source = fs.readFileSync(filePath, "utf8");
    const relPath = path.relative(WEB_ROOT, filePath);
    violations.push(...findLowContrastTextViolations(source, relPath));
  }
  assert.equal(
    violations.length,
    0,
    `Found banned low-contrast Tailwind text utilities:\n${violations
      .map((v) => `  ${v.file}:${v.line} (${v.token}): ${v.snippet}`)
      .join("\n")}`,
  );
});
