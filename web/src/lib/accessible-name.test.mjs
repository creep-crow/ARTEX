import {
  hasAccessibleChildren,
  hasAccessibleNameProps,
  isIconButtonSize,
  warnMissingAccessibleName,
} from "./accessible-name.ts";
import assert from "node:assert/strict";
import test from "node:test";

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
