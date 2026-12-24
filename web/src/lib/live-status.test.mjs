import * as React from "react";

import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const srcRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "next/link") {
      return nextResolve("next/link.js", context);
    }
    if (specifier.startsWith("@/")) {
      const base = path.join(srcRoot, specifier.slice(2));
      for (const candidate of [
        base,
        `${base}.tsx`,
        `${base}.ts`,
        path.join(base, "index.tsx"),
        path.join(base, "index.ts"),
      ]) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true };
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith("file://") && url.endsWith(".tsx")) {
      const source = fs.readFileSync(fileURLToPath(url), "utf8");
      const { outputText } = ts.transpileModule(source, {
        fileName: fileURLToPath(url),
        compilerOptions: {
          module: ts.ModuleKind.ESNext,
          target: ts.ScriptTarget.ES2022,
          jsx: ts.JsxEmit.ReactJSX,
        },
      });
      return { format: "module", source: outputText, shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

const [
  { Field, FieldDescription, FieldError, FieldLabel },
  { Input },
  { Textarea },
  { LiveStatus },
  { AssetDslSearch },
] = await Promise.all([
  import("@/components/ui/field"),
  import("@/components/ui/input"),
  import("@/components/ui/textarea"),
  import("@/components/ui/live-status"),
  import("@/components/asset-dsl-search"),
]);

function findTagBySlot(html, slot) {
  const regex = new RegExp(`<[^>]+data-slot="${slot}"[^>]*>`);
  return html.match(regex)?.[0] ?? null;
}

function findAllLiveRegions(html) {
  return [...html.matchAll(/<([a-z]+)\b([^>]*data-slot="live-status"[^>]*)>([\s\S]*?)<\/\1>/g)].map((match) => ({
    tag: match[1],
    attrs: match[2],
    text: match[3],
  }));
}

function getAttr(tagOrAttrs, name) {
  if (!tagOrAttrs) return null;
  const regex = new RegExp(`\\b${name}="([^"]*)"`);
  return tagOrAttrs.match(regex)?.[1] ?? null;
}

test("Field propagates aria-invalid and aria-describedby from mounted FieldError to Input and Textarea", () => {
  for (const [name, control, slot] of [
    ["Input", React.createElement(Input, { id: "dup-id" }), "input"],
    ["Textarea", React.createElement(Textarea, { id: "triage-note", rows: 3 }), "textarea"],
  ]) {
    const html = renderToStaticMarkup(
      React.createElement(
        Field,
        null,
        React.createElement(FieldLabel, null, `${name} 标签`),
        control,
        React.createElement(FieldDescription, null, "辅助说明"),
        React.createElement(FieldError, null, "校验失败"),
      ),
    );

    const controlTag = findTagBySlot(html, slot);
    const descId = getAttr(findTagBySlot(html, "field-description"), "id");
    const errorTag = findTagBySlot(html, "field-error");
    const errorId = getAttr(errorTag, "id");

    assert.equal(getAttr(errorTag, "role"), "alert", `${name}: FieldError must render role="alert"`);
    assert.equal(getAttr(controlTag, "aria-invalid"), "true", `${name}: control should inherit aria-invalid="true"`);
    assert.equal(
      getAttr(controlTag, "aria-describedby"),
      `${descId} ${errorId}`,
      `${name}: control aria-describedby should include description and error IDs`,
    );
  }
});

test("Field propagates aria-invalid from data-invalid and respects explicit caller overrides", () => {
  const invalidHtml = renderToStaticMarkup(
    React.createElement(
      Field,
      { "data-invalid": true },
      React.createElement(FieldLabel, null, "字段"),
      React.createElement(Input, null),
    ),
  );
  assert.equal(getAttr(findTagBySlot(invalidHtml, "input"), "aria-invalid"), "true");

  const overrideHtml = renderToStaticMarkup(
    React.createElement(
      Field,
      { "data-invalid": true },
      React.createElement(FieldLabel, null, "字段"),
      React.createElement(Input, { "aria-invalid": false }),
      React.createElement(FieldError, null, "错误"),
    ),
  );
  assert.equal(getAttr(findTagBySlot(overrideHtml, "input"), "aria-invalid"), "false");

  const emptyErrorHtml = renderToStaticMarkup(
    React.createElement(
      Field,
      { "data-invalid": false },
      React.createElement(FieldLabel, null, "字段"),
      React.createElement(Textarea, null),
      React.createElement(FieldError, { errors: [] }),
    ),
  );
  assert.equal(getAttr(findTagBySlot(emptyErrorHtml, "textarea"), "aria-invalid"), null);

  const multiControlHtml = renderToStaticMarkup(
    React.createElement(
      Field,
      { "data-invalid": true },
      React.createElement(FieldLabel, null, "范围"),
      React.createElement(Input, { "aria-label": "起点" }),
      React.createElement(Input, { "aria-label": "终点" }),
    ),
  );
  const inputs = [...multiControlHtml.matchAll(/<input\b[^>]*>/g)].map((m) => m[0]);
  assert.equal(inputs.length, 2);
  for (const tag of inputs) {
    assert.equal(getAttr(tag, "aria-invalid"), null, "Multi-control Field must not auto-propagate aria-invalid");
  }
});

test("LiveStatus renders polite and assertive ARIA live-region roles and stays mounted when empty", () => {
  const politeHtml = renderToStaticMarkup(
    React.createElement(LiveStatus, { as: "p", tone: "polite", className: "text-xs" }, "找到 5 条"),
  );
  const [polite] = findAllLiveRegions(politeHtml);
  assert.equal(polite.tag, "p");
  assert.equal(getAttr(polite.attrs, "role"), "status");
  assert.equal(getAttr(polite.attrs, "aria-live"), "polite");
  assert.equal(getAttr(polite.attrs, "aria-atomic"), "true");
  assert.equal(getAttr(polite.attrs, "data-empty"), null);
  assert.equal(getAttr(polite.attrs, "class"), "text-xs");
  assert.equal(polite.text, "找到 5 条");

  const assertiveHtml = renderToStaticMarkup(
    React.createElement(
      LiveStatus,
      { id: "goal-err", as: "span", tone: "assertive", className: "text-destructive" },
      "添加失败",
    ),
  );
  const [assertive] = findAllLiveRegions(assertiveHtml);
  assert.equal(assertive.tag, "span");
  assert.equal(getAttr(assertive.attrs, "id"), "goal-err");
  assert.equal(getAttr(assertive.attrs, "role"), "alert");
  assert.equal(getAttr(assertive.attrs, "aria-live"), "assertive");
  assert.equal(getAttr(assertive.attrs, "aria-atomic"), "true");
  assert.equal(assertive.text, "添加失败");

  const emptyHtml = renderToStaticMarkup(
    React.createElement(LiveStatus, { id: "persistent-status", tone: "polite", className: "mt-2 text-xs" }, ""),
  );
  const [empty] = findAllLiveRegions(emptyHtml);
  assert.ok(empty, "Empty LiveStatus must remain mounted in the DOM");
  assert.equal(getAttr(empty.attrs, "id"), "persistent-status");
  assert.equal(getAttr(empty.attrs, "role"), "status");
  assert.equal(getAttr(empty.attrs, "aria-live"), "polite");
  assert.equal(getAttr(empty.attrs, "aria-atomic"), "true");
  assert.equal(getAttr(empty.attrs, "data-empty"), "true");
  assert.equal(getAttr(empty.attrs, "class"), "sr-only");
  assert.equal(empty.text, "");
});

test("AssetDslSearch keeps persistent polite and assertive LiveStatus regions across query states", () => {
  const noop = () => undefined;

  const emptyQueryRegions = findAllLiveRegions(
    renderToStaticMarkup(
      React.createElement(AssetDslSearch, { query: "", onChange: noop, loading: false, error: "", count: 0 }),
    ),
  );
  assert.equal(emptyQueryRegions.length, 2);
  assert.equal(getAttr(emptyQueryRegions[0].attrs, "role"), "status");
  assert.equal(getAttr(emptyQueryRegions[0].attrs, "data-empty"), "true");
  assert.equal(getAttr(emptyQueryRegions[1].attrs, "role"), "alert");
  assert.equal(getAttr(emptyQueryRegions[1].attrs, "data-empty"), "true");

  const loadingRegions = findAllLiveRegions(
    renderToStaticMarkup(
      React.createElement(AssetDslSearch, {
        query: "domain=example",
        onChange: noop,
        loading: true,
        error: "",
        count: 0,
      }),
    ),
  );
  assert.equal(loadingRegions[0].text, "搜索中…");
  assert.equal(getAttr(loadingRegions[0].attrs, "role"), "status");
  assert.equal(getAttr(loadingRegions[1].attrs, "data-empty"), "true");

  const errorRegions = findAllLiveRegions(
    renderToStaticMarkup(
      React.createElement(AssetDslSearch, {
        query: "domain=",
        onChange: noop,
        loading: false,
        error: "语法错误",
        count: 0,
      }),
    ),
  );
  assert.equal(getAttr(errorRegions[0].attrs, "data-empty"), "true");
  assert.equal(errorRegions[1].text, "语法错误");
  assert.equal(getAttr(errorRegions[1].attrs, "role"), "alert");

  const countRegions = findAllLiveRegions(
    renderToStaticMarkup(
      React.createElement(AssetDslSearch, {
        query: "domain=example",
        onChange: noop,
        loading: false,
        error: "",
        count: 42,
      }),
    ),
  );
  assert.equal(countRegions[0].text, "找到 42 条");
  assert.equal(getAttr(countRegions[0].attrs, "role"), "status");
  assert.equal(getAttr(countRegions[1].attrs, "data-empty"), "true");
});
