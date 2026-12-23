import * as React from "react";

import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

import {
  hasAccessibleChildren,
  hasAccessibleNameProps,
  isIconButtonSize,
  warnMissingAccessibleName,
} from "./accessible-name.ts";
import assert from "node:assert/strict";
import fs from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const srcRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

registerHooks({
  resolve(specifier, context, nextResolve) {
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
  { NativeSelect, NativeSelectOption },
  { Checkbox },
  { Switch },
  { Select, SelectTrigger, SelectValue },
] = await Promise.all([
  import("@/components/ui/field"),
  import("@/components/ui/input"),
  import("@/components/ui/textarea"),
  import("@/components/ui/native-select"),
  import("@/components/ui/checkbox"),
  import("@/components/ui/switch"),
  import("@/components/ui/select"),
]);

function captureDevWarnings(fn, env = "development") {
  const prevEnv = process.env.NODE_ENV;
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    process.env.NODE_ENV = env;
    const result = fn();
    return { result, warnings };
  } finally {
    process.env.NODE_ENV = prevEnv;
    console.warn = originalWarn;
  }
}

test("hasAccessibleNameProps accepts aria-label, aria-labelledby, and id", () => {
  assert.equal(hasAccessibleNameProps({ "aria-label": "关闭详情" }), true);
  assert.equal(hasAccessibleNameProps({ "aria-labelledby": "field-label" }), true);
  assert.equal(hasAccessibleNameProps({ id: "web-search-backend" }), true);
  assert.equal(hasAccessibleNameProps({ "aria-label": "   " }), false);
  assert.equal(hasAccessibleNameProps({}), false);
});

test("hasAccessibleNameProps only accepts title when allowTitle is enabled", () => {
  assert.equal(hasAccessibleNameProps({ title: "编辑规则" }), false);
  assert.equal(hasAccessibleNameProps({ title: "编辑规则" }, { allowTitle: true }), true);
  assert.equal(hasAccessibleNameProps({ title: "  " }, { allowTitle: true }), false);
});

test("hasAccessibleChildren detects text, numbers, sr-only spans, and ignores aria-hidden icons", () => {
  assert.equal(hasAccessibleChildren("下一页"), true);
  assert.equal(hasAccessibleChildren(1), true);
  assert.equal(hasAccessibleChildren("   "), false);
  assert.equal(hasAccessibleChildren(null), false);

  const iconOnly = { props: { className: "size-4" } };
  assert.equal(hasAccessibleChildren(iconOnly), false);

  const hiddenIconWithSrOnly = [
    { props: { "aria-hidden": "true", children: "ignored" } },
    { props: { className: "sr-only", children: "返回 Agent 列表" } },
  ];
  assert.equal(hasAccessibleChildren(hiddenIconWithSrOnly), true);

  const hiddenOnly = { props: { "aria-hidden": true, children: "hidden text" } };
  assert.equal(hasAccessibleChildren(hiddenOnly), false);

  const linkWithAriaLabel = { props: { href: "/system/agents", "aria-label": "返回 Agent 列表" } };
  assert.equal(hasAccessibleChildren(linkWithAriaLabel), true);
});

test("isIconButtonSize identifies all icon button size variants", () => {
  assert.equal(isIconButtonSize("icon"), true);
  assert.equal(isIconButtonSize("icon-xs"), true);
  assert.equal(isIconButtonSize("icon-sm"), true);
  assert.equal(isIconButtonSize("icon-lg"), true);
  assert.equal(isIconButtonSize("default"), false);
  assert.equal(isIconButtonSize("sm"), false);
  assert.equal(isIconButtonSize(undefined), false);
});

test("warnMissingAccessibleName logs in development and is silent in production", () => {
  const prevEnv = process.env.NODE_ENV;
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args.join(" "));

  try {
    process.env.NODE_ENV = "development";
    warnMissingAccessibleName("Switch", "Provide aria-label.");
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /\[a11y\] <Switch>/);

    process.env.NODE_ENV = "production";
    warnMissingAccessibleName("Switch", "Provide aria-label.");
    assert.equal(warnings.length, 1);
  } finally {
    process.env.NODE_ENV = prevEnv;
    console.warn = originalWarn;
  }
});

function findTagBySlot(html, slot) {
  const regex = new RegExp(`<[^>]+data-slot="${slot}"[^>]*>`);
  return html.match(regex)?.[0] ?? null;
}

function getAttr(tag, name) {
  if (!tag) return null;
  const regex = new RegExp(`\\b${name}="([^"]+)"`);
  return tag.match(regex)?.[1] ?? null;
}

test("Field automatically wires matching htmlFor/id and aria-describedby across form primitives", () => {
  const cases = [
    {
      name: "Input",
      control: React.createElement(Input, { placeholder: "example" }),
      tagPattern: /<input\b[^>]*>/,
    },
    {
      name: "Textarea",
      control: React.createElement(Textarea, { rows: 3 }),
      tagPattern: /<textarea\b[^>]*>/,
    },
    {
      name: "NativeSelect",
      control: React.createElement(
        NativeSelect,
        { defaultValue: "a" },
        React.createElement(NativeSelectOption, { value: "a" }, "A"),
      ),
      tagPattern: /<select\b[^>]*>/,
    },
    {
      name: "Checkbox",
      control: React.createElement(Checkbox, null),
      tagPattern: /<button\b[^>]*data-slot="checkbox"[^>]*>/,
    },
    {
      name: "Switch",
      control: React.createElement(Switch, null),
      tagPattern: /<button\b[^>]*data-slot="switch"[^>]*>/,
    },
    {
      name: "SelectTrigger",
      control: React.createElement(
        Select,
        { defaultValue: "a" },
        React.createElement(SelectTrigger, null, React.createElement(SelectValue, { placeholder: "请选择" })),
      ),
      tagPattern: /<button\b[^>]*data-slot="select-trigger"[^>]*>/,
    },
  ];

  for (const { name, control, tagPattern } of cases) {
    const { result: html, warnings } = captureDevWarnings(() =>
      renderToStaticMarkup(
        React.createElement(
          Field,
          null,
          React.createElement(FieldLabel, null, `${name} 标签`),
          control,
          React.createElement(FieldDescription, null, "辅助说明"),
          React.createElement(FieldError, null, "错误信息"),
        ),
      ),
    );

    assert.equal(warnings.length, 0, `${name} inside <Field> should not emit dev warnings`);

    const labelTag = findTagBySlot(html, "field-label");
    const labelFor = getAttr(labelTag, "for");
    assert.ok(labelFor, `${name}: FieldLabel should render a non-empty for attribute`);

    const controlTag = html.match(tagPattern)?.[0];
    assert.ok(controlTag, `${name}: control element should render`);

    const controlId = getAttr(controlTag, "id");
    assert.equal(controlId, labelFor, `${name}: control id should match FieldLabel htmlFor`);

    const descId = getAttr(findTagBySlot(html, "field-description"), "id");
    const errorId = getAttr(findTagBySlot(html, "field-error"), "id");
    assert.ok(descId, `${name}: FieldDescription should render an id`);
    assert.ok(errorId, `${name}: FieldError should render an id`);

    const describedBy = getAttr(controlTag, "aria-describedby");
    assert.equal(
      describedBy,
      `${descId} ${errorId}`,
      `${name}: aria-describedby should join description and error IDs`,
    );
  }
});

test("Field omits empty FieldError from aria-describedby", () => {
  const { result: html, warnings } = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        Field,
        null,
        React.createElement(FieldLabel, null, "端口"),
        React.createElement(Input, { type: "number" }),
        React.createElement(FieldDescription, null, "监听端口"),
        React.createElement(FieldError, { errors: [] }),
      ),
    ),
  );

  assert.equal(warnings.length, 0);
  const descId = getAttr(findTagBySlot(html, "field-description"), "id");
  const describedBy = getAttr(findTagBySlot(html, "input"), "aria-describedby");
  assert.ok(descId);
  assert.equal(describedBy, descId);
  assert.equal(findTagBySlot(html, "field-error"), null);
});

test("Explicit htmlFor, id, and aria-describedby override Field context defaults", () => {
  const { result: html, warnings } = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        Field,
        null,
        React.createElement(FieldLabel, { htmlFor: "custom-control-id" }, "自定义字段"),
        React.createElement(Input, { id: "custom-control-id", "aria-describedby": "custom-help" }),
        React.createElement(FieldDescription, { id: "custom-help" }, "自定义说明"),
      ),
    ),
  );

  assert.equal(warnings.length, 0);
  assert.equal(getAttr(findTagBySlot(html, "field-label"), "for"), "custom-control-id");
  assert.equal(getAttr(findTagBySlot(html, "input"), "id"), "custom-control-id");
  assert.equal(getAttr(findTagBySlot(html, "input"), "aria-describedby"), "custom-help");
  assert.equal(getAttr(findTagBySlot(html, "field-description"), "id"), "custom-help");
});

test("Standalone unlabeled form controls warn in development, skip hidden inputs, and stay silent in production", () => {
  const standaloneControls = [
    { name: "Input", el: React.createElement(Input, { placeholder: "无标签" }) },
    { name: "Textarea", el: React.createElement(Textarea, { placeholder: "无标签" }) },
    { name: "Checkbox", el: React.createElement(Checkbox, null) },
    {
      name: "NativeSelect",
      el: React.createElement(NativeSelect, null, React.createElement(NativeSelectOption, { value: "1" }, "1")),
    },
    { name: "Switch", el: React.createElement(Switch, null) },
    {
      name: "SelectTrigger",
      el: React.createElement(
        Select,
        null,
        React.createElement(SelectTrigger, null, React.createElement(SelectValue, { placeholder: "无标签" })),
      ),
    },
  ];

  for (const { name, el } of standaloneControls) {
    const dev = captureDevWarnings(() => renderToStaticMarkup(el), "development");
    assert.equal(dev.warnings.length, 1, `${name} should warn once in development when unlabeled`);
    assert.match(dev.warnings[0], new RegExp(`\\[a11y\\] <${name}>`));

    const prod = captureDevWarnings(() => renderToStaticMarkup(el), "production");
    assert.equal(prod.warnings.length, 0, `${name} should not warn in production`);
  }

  const hiddenInput = captureDevWarnings(
    () => renderToStaticMarkup(React.createElement(Input, { type: "hidden", value: "token" })),
    "development",
  );
  assert.equal(hiddenInput.warnings.length, 0, 'Input with type="hidden" should not warn');

  const labeledInput = captureDevWarnings(
    () => renderToStaticMarkup(React.createElement(Input, { "aria-label": "搜索" })),
    "development",
  );
  assert.equal(labeledInput.warnings.length, 0, "Labeled standalone Input should not warn");
});
