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
    if (specifier === "next/link") {
      return nextResolve("next/link.js", context);
    }
    if (
      specifier.startsWith("@/") ||
      ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL?.startsWith("file://"))
    ) {
      const base = specifier.startsWith("@/")
        ? path.join(srcRoot, specifier.slice(2))
        : path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier);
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
  { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet },
  { Input },
  { Textarea },
  { NativeSelect, NativeSelectOption },
  { Checkbox },
  { Switch },
  { Select, SelectTrigger, SelectValue },
  { AssetInterceptRulesEditor },
  { TaskRewriteRulesEditor },
  { TaskLLMProfileChain },
  { MentionTextarea },
] = await Promise.all([
  import("@/components/ui/field"),
  import("@/components/ui/input"),
  import("@/components/ui/textarea"),
  import("@/components/ui/native-select"),
  import("@/components/ui/checkbox"),
  import("@/components/ui/switch"),
  import("@/components/ui/select"),
  import("@/components/asset-intercept-rules-editor"),
  import("@/components/task-rewrite-rules-editor"),
  import("@/components/task-llm-profile-chain"),
  import("@/components/mention-textarea"),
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

const noop = () => undefined;

function collectAllIds(html) {
  return [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
}

function collectAllLabelFors(html) {
  return [...html.matchAll(/<label\b[^>]*\bfor="([^"]+)"[^>]*>/g)].map((m) => m[1]);
}

function assertUniqueIdsAndValidLabelTargets(html, contextLabel) {
  const ids = collectAllIds(html);
  const seen = new Set();
  const duplicates = [];
  for (const id of ids) {
    if (seen.has(id)) {
      duplicates.push(id);
    }
    seen.add(id);
  }
  assert.deepEqual(duplicates, [], `${contextLabel}: rendered HTML must not contain duplicate DOM IDs`);

  for (const forTarget of collectAllLabelFors(html)) {
    assert.ok(seen.has(forTarget), `${contextLabel}: <label for="${forTarget}"> must point to an existing DOM id`);
  }
}

test("Auto FieldLabel stays associated when a single control supplies an explicit id", () => {
  const cases = [
    {
      name: "Input",
      id: "explicit-input-id",
      control: React.createElement(Input, { id: "explicit-input-id", placeholder: "example" }),
      tagPattern: /<input\b[^>]*>/,
    },
    {
      name: "Textarea",
      id: "explicit-textarea-id",
      control: React.createElement(Textarea, { id: "explicit-textarea-id", rows: 3 }),
      tagPattern: /<textarea\b[^>]*>/,
    },
    {
      name: "NativeSelect",
      id: "explicit-native-select-id",
      control: React.createElement(
        NativeSelect,
        { id: "explicit-native-select-id", defaultValue: "a" },
        React.createElement(NativeSelectOption, { value: "a" }, "A"),
      ),
      tagPattern: /<select\b[^>]*>/,
    },
    {
      name: "Checkbox",
      id: "explicit-checkbox-id",
      control: React.createElement(Checkbox, { id: "explicit-checkbox-id" }),
      tagPattern: /<button\b[^>]*data-slot="checkbox"[^>]*>/,
    },
    {
      name: "Switch",
      id: "explicit-switch-id",
      control: React.createElement(Switch, { id: "explicit-switch-id" }),
      tagPattern: /<button\b[^>]*data-slot="switch"[^>]*>/,
    },
    {
      name: "SelectTrigger",
      id: "explicit-select-trigger-id",
      control: React.createElement(
        Select,
        { defaultValue: "a" },
        React.createElement(
          SelectTrigger,
          { id: "explicit-select-trigger-id" },
          React.createElement(SelectValue, { placeholder: "请选择" }),
        ),
      ),
      tagPattern: /<button\b[^>]*data-slot="select-trigger"[^>]*>/,
    },
  ];

  for (const { name, id, control, tagPattern } of cases) {
    const { result: html, warnings } = captureDevWarnings(() =>
      renderToStaticMarkup(
        React.createElement(
          Field,
          null,
          React.createElement(FieldLabel, null, `${name} 自动标签`),
          control,
          React.createElement(FieldDescription, null, "辅助说明"),
        ),
      ),
    );

    assert.equal(warnings.length, 0, `${name}: should not emit dev warnings`);
    assertUniqueIdsAndValidLabelTargets(html, `${name} explicit id`);

    const labelFor = getAttr(findTagBySlot(html, "field-label"), "for");
    const controlTag = html.match(tagPattern)?.[0];
    const controlId = getAttr(controlTag, "id");
    const descId = getAttr(findTagBySlot(html, "field-description"), "id");

    assert.equal(controlId, id, `${name}: control should preserve explicit id`);
    assert.equal(labelFor, id, `${name}: auto FieldLabel htmlFor should match control's explicit id`);
    assert.equal(getAttr(controlTag, "aria-describedby"), descId, `${name}: aria-describedby should link description`);
  }
});

test("Multi-row AssetInterceptRulesEditor in FieldSet uses group semantics with zero duplicate IDs", () => {
  const twoRules = [
    { action: "block", kind: "fuzzy_domain", pattern: ".gov.cn", note: "政府域名", enabled: true },
    { action: "allow", kind: "exact_domain", pattern: "staging.example.com", note: "测试环境", enabled: true },
  ];

  const { result: html, warnings } = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        FieldSet,
        { className: "gap-2" },
        React.createElement(FieldLegend, { variant: "label", className: "mb-0" }, "任务级拦截 / 允许规则"),
        React.createElement(AssetInterceptRulesEditor, { value: twoRules, onChange: noop }),
        React.createElement(FieldDescription, null, "应用模板时预填这些任务级规则。"),
      ),
    ),
  );

  assert.equal(warnings.length, 0, "Multi-row AssetInterceptRulesEditor in FieldSet should not emit dev warnings");
  assertUniqueIdsAndValidLabelTargets(html, "AssetInterceptRulesEditor in FieldSet");
  assert.match(html, /<fieldset\b[^>]*data-slot="field-set"/, "Should render fieldset group semantics");
  assert.match(html, /<legend\b[^>]*data-slot="field-legend"/, "Should render legend for group label");
  assert.equal(
    collectAllIds(html).length,
    0,
    "Controls with distinct aria-labels should not emit unneeded duplicate IDs",
  );

  const selects = [...html.matchAll(/<select\b[^>]*>/g)].map((m) => m[0]);
  const inputs = [...html.matchAll(/<input\b[^>]*>/g)].map((m) => m[0]);
  assert.equal(selects.length, 4, "Two rules should render 4 select controls");
  assert.equal(inputs.length, 4, "Two rules should render 4 input controls");

  const ariaLabels = [...selects, ...inputs].map((tag) => getAttr(tag, "aria-label"));
  assert.equal(new Set(ariaLabels).size, 8, "All 8 controls across 2 rows should have distinct aria-labels");
});

test("Multi-row editors and direct multi-control Fields never emit duplicate DOM IDs", () => {
  const twoInterceptRules = [
    { action: "block", kind: "fuzzy_domain", pattern: ".gov.cn", note: "", enabled: true },
    { action: "allow", kind: "exact_ip", pattern: "203.0.113.10", note: "", enabled: true },
  ];

  const interceptInField = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        Field,
        null,
        React.createElement(FieldLabel, null, "任务级拦截 / 允许规则"),
        React.createElement(AssetInterceptRulesEditor, { value: twoInterceptRules, onChange: noop }),
      ),
    ),
  );
  assert.equal(interceptInField.warnings.length, 0);
  const interceptControlIds = [...interceptInField.result.matchAll(/<(?:select|input)\b[^>]*\bid="([^"]+)"/g)].map(
    (m) => m[1],
  );
  assert.deepEqual(
    interceptControlIds,
    [],
    "Controls with distinct aria-labels inside AssetInterceptRulesEditor must not inherit shared field.controlId",
  );

  const directMultiControl = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        Field,
        null,
        React.createElement(FieldLabel, null, "端口范围"),
        React.createElement(Input, { "aria-label": "起始端口" }),
        React.createElement(Input, { "aria-label": "结束端口" }),
      ),
    ),
  );
  assert.equal(directMultiControl.warnings.length, 0);
  assertUniqueIdsAndValidLabelTargets(directMultiControl.result, "Direct multi-control Field");
  assert.equal(
    getAttr(findTagBySlot(directMultiControl.result, "field-label"), "for"),
    null,
    "Multi-control FieldLabel should not emit a shared htmlFor target",
  );

  const twoRewriteRules = [
    {
      name: "r1",
      priority: 10,
      enabled: true,
      scope_type: "exact_host",
      scope_pattern: "a.example.com",
      methods: [],
      section: "request_header",
      action: "set",
      match_key: "Cookie",
      match_mode: "string",
      match_pattern: "",
      replace_value: "sid=1",
    },
    {
      name: "r2",
      priority: 20,
      enabled: true,
      scope_type: "exact_host",
      scope_pattern: "b.example.com",
      methods: [],
      section: "request_header",
      action: "set",
      match_key: "Authorization",
      match_mode: "string",
      match_pattern: "",
      replace_value: "Bearer secret",
    },
  ];

  const rewriteInFieldSet = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(
        FieldSet,
        null,
        React.createElement(FieldLegend, { variant: "label" }, "任务级代理替换规则"),
        React.createElement(TaskRewriteRulesEditor, { value: twoRewriteRules, onChange: noop }),
      ),
    ),
  );
  assert.equal(rewriteInFieldSet.warnings.length, 0);
  assertUniqueIdsAndValidLabelTargets(rewriteInFieldSet.result, "TaskRewriteRulesEditor in FieldSet");
  assert.match(rewriteInFieldSet.result, /aria-label="删除第 1 条替换规则"/);
  assert.match(rewriteInFieldSet.result, /aria-label="删除第 2 条替换规则"/);
});

test("TaskLLMProfileChain pairs active profile Label with SelectTrigger id", () => {
  const profiles = [
    { id: "1", name: "Primary", model: "gpt-5", is_default: true },
    { id: "2", name: "Backup", model: "claude-4", is_default: false },
  ];

  const { result: html, warnings } = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(TaskLLMProfileChain, {
        profiles,
        value: ["1", "2"],
        onValueChange: noop,
        activeProfileId: "1",
        onActiveProfileChange: noop,
        inputId: "llm-chain-input",
      }),
    ),
  );

  assert.equal(warnings.length, 0);
  assertUniqueIdsAndValidLabelTargets(html, "TaskLLMProfileChain");

  const labelFor = getAttr(findTagBySlot(html, "label"), "for");
  const triggerId = getAttr(findTagBySlot(html, "select-trigger"), "id");
  assert.ok(labelFor, "Active profile label should have a for attribute");
  assert.equal(triggerId, labelFor, "Active profile SelectTrigger id should match Label htmlFor");
});

test("MentionTextarea preserves native textarea semantics and renders polite live region", () => {
  const { result: html, warnings } = captureDevWarnings(() =>
    renderToStaticMarkup(
      React.createElement(MentionTextarea, {
        value: "",
        onValueChange: noop,
      }),
    ),
  );

  assert.equal(warnings.length, 0, "MentionTextarea should not emit accessibility dev warnings");
  const textareaTag = html.match(/<textarea\b[^>]*>/)?.[0];
  assert.ok(textareaTag, "MentionTextarea should render a native <textarea>");
  assert.equal(getAttr(textareaTag, "role"), null, "Native textarea must not override role with combobox");
  assert.equal(getAttr(textareaTag, "aria-haspopup"), null, "Native textarea must not set aria-haspopup");
  assert.equal(getAttr(textareaTag, "aria-expanded"), null, "Native textarea must not set aria-expanded");
  assert.equal(
    getAttr(textareaTag, "aria-activedescendant"),
    null,
    "Native textarea must not set aria-activedescendant",
  );
  assert.equal(getAttr(textareaTag, "aria-autocomplete"), "list");
  assert.equal(getAttr(textareaTag, "aria-label"), "消息，输入 @ 引用记录");

  const liveRegion = html.match(/<div\b[^>]*class="sr-only"[^>]*>/)?.[0];
  assert.ok(liveRegion, "MentionTextarea should render a visually hidden live region");
  assert.equal(getAttr(liveRegion, "role"), "status");
  assert.equal(getAttr(liveRegion, "aria-live"), "polite");
  assert.equal(getAttr(liveRegion, "aria-atomic"), "true");
});
