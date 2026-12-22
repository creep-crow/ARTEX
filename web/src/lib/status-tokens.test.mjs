import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "../..");
const GLOBALS_CSS = path.join(WEB_ROOT, "src/app/globals.css");
const PRESETS_DIR = path.join(WEB_ROOT, "src/styles/presets");
const BADGE_TSX = path.join(WEB_ROOT, "src/components/ui/badge.tsx");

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

  const statuses = ["destructive", "success", "warning", "info"];
  for (const preset of presets) {
    for (const [mode, vars] of [
      ["light", preset.light],
      ["dark", preset.dark],
    ]) {
      const label = `${preset.name} (${mode})`;
      for (const surface of ["--background", "--card", "--muted"]) {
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

        for (const surface of ["--background", "--card", "--muted"]) {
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
