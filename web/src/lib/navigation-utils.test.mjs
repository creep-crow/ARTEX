import * as React from "react";

import { Tabs as TabsPrimitive } from "radix-ui";
import { renderToStaticMarkup } from "react-dom/server";

import {
  buildTabUrl,
  getActiveSubItemUrl,
  isNestedPathMatch,
  normalizePathname,
  resolveTabParam,
  resolveVisibleTabs,
} from "./navigation-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("normalizePathname strips trailing slashes and decodes URI segments", () => {
  assert.equal(normalizePathname("/"), "/");
  assert.equal(normalizePathname("///"), "/");
  assert.equal(normalizePathname("/dashboard/"), "/dashboard");
  assert.equal(normalizePathname("/function/tasks/detail/"), "/function/tasks/detail");
  assert.equal(normalizePathname("/%E5%8A%9F%E8%83%BD/"), "/功能");
});

test("isNestedPathMatch handles exact, nested, and trailing-slash routes without false prefix matches", () => {
  assert.equal(isNestedPathMatch("/dashboard/", "/dashboard"), true);
  assert.equal(isNestedPathMatch("/function/tasks/detail/", "/function/tasks"), true);
  assert.equal(isNestedPathMatch("/function/tasks-archive/", "/function/tasks"), false);
  assert.equal(isNestedPathMatch("/system/intercept/", "/system/intercept"), true);
  assert.equal(isNestedPathMatch("/system/intercept/approvals/", "/system/intercept/approvals"), true);
});

test("getActiveSubItemUrl selects the most specific matching sibling sub-item", () => {
  const interceptUrls = ["/system/intercept", "/system/intercept/assets", "/system/intercept/approvals"];
  assert.equal(getActiveSubItemUrl("/system/intercept/", interceptUrls), "/system/intercept");
  assert.equal(getActiveSubItemUrl("/system/intercept/assets/", interceptUrls), "/system/intercept/assets");
  assert.equal(getActiveSubItemUrl("/system/intercept/approvals/", interceptUrls), "/system/intercept/approvals");
  assert.equal(getActiveSubItemUrl("/system/intercept/approvals/42/", interceptUrls), "/system/intercept/approvals");
  assert.equal(getActiveSubItemUrl("/dashboard/", interceptUrls), null);
});

test("resolveTabParam validates allowed tabs and falls back cleanly", () => {
  const taskTabs = ["sessions", "overview", "findings", "intercept", "report"];
  assert.equal(resolveTabParam("findings", taskTabs, "sessions"), "findings");
  assert.equal(resolveTabParam("invalid", taskTabs, "sessions"), "sessions");
  assert.equal(resolveTabParam(null, taskTabs, "sessions"), "sessions");
  assert.equal(resolveTabParam("", taskTabs, "sessions"), "sessions");
});

test("buildTabUrl preserves existing query parameters and trailing slashes", () => {
  const params = new URLSearchParams("id=42&context_task=7&tab=overview");
  assert.equal(
    buildTabUrl("/function/findings/detail/", params, "lineage"),
    "/function/findings/detail/?id=42&context_task=7&tab=lineage",
  );
  assert.equal(
    buildTabUrl("/function/tasks/detail", new URLSearchParams("id=9"), "findings"),
    "/function/tasks/detail?id=9&tab=findings",
  );
});

test("resolveVisibleTabs keeps primary tabs and promotes only the active overflow tab", () => {
  const primary = [
    { value: "sessions", label: "会话" },
    { value: "overview", label: "总览" },
    { value: "findings", label: "发现" },
    { value: "intercept", label: "拦截审批" },
    { value: "report", label: "报告" },
  ];
  const overflow = [
    { value: "graph", label: "探索链路" },
    { value: "broadcast", label: "播报板" },
    { value: "retests", label: "复测" },
    { value: "assets", label: "测试资产" },
    { value: "coverage", label: "资产覆盖图" },
  ];

  const primaryState = resolveVisibleTabs(primary, overflow, "findings");
  assert.equal(primaryState.activeOverflowTab, null);
  assert.deepEqual(
    primaryState.visibleTabs.map((t) => t.value),
    ["sessions", "overview", "findings", "intercept", "report"],
  );

  const overflowState = resolveVisibleTabs(primary, overflow, "graph");
  assert.deepEqual(overflowState.activeOverflowTab, { value: "graph", label: "探索链路" });
  assert.deepEqual(
    overflowState.visibleTabs.map((t) => t.value),
    ["sessions", "overview", "findings", "intercept", "report", "graph"],
  );
});

function parseTagAttributes(html, role) {
  const results = [];
  const tagRegex = /<([a-z0-9-]+)\s+([^>]*?)>/gi;
  for (const match of html.matchAll(tagRegex)) {
    const attrsText = match[2];
    const attrs = {};
    for (const attrMatch of attrsText.matchAll(/([a-zA-Z0-9:-]+)="([^"]*)"/g)) {
      attrs[attrMatch[1]] = attrMatch[2];
    }
    if (attrs.role === role) {
      results.push(attrs);
    }
  }
  return results;
}

test("Radix Tabs with resolveVisibleTabs keeps valid aria-labelledby, aria-controls, and selected tab in DOM", () => {
  const primary = [
    { value: "sessions", label: "会话" },
    { value: "overview", label: "总览" },
    { value: "findings", label: "发现" },
    { value: "intercept", label: "拦截审批" },
    { value: "report", label: "报告" },
  ];
  const overflow = [
    { value: "graph", label: "探索链路" },
    { value: "broadcast", label: "播报板" },
    { value: "retests", label: "复测" },
    { value: "assets", label: "测试资产" },
    { value: "coverage", label: "资产覆盖图" },
  ];

  for (const activeValue of ["sessions", "graph", "coverage"]) {
    const { visibleTabs } = resolveVisibleTabs(primary, overflow, activeValue);
    const html = renderToStaticMarkup(
      React.createElement(
        TabsPrimitive.Root,
        { value: activeValue },
        React.createElement(
          TabsPrimitive.List,
          null,
          ...visibleTabs.map((t) =>
            React.createElement(TabsPrimitive.Trigger, { key: t.value, value: t.value }, t.label),
          ),
        ),
        ...visibleTabs.map((t) =>
          React.createElement(TabsPrimitive.Content, { key: t.value, value: t.value }, `Panel ${t.value}`),
        ),
      ),
    );

    const tabs = parseTagAttributes(html, "tab");
    const panels = parseTagAttributes(html, "tabpanel");
    const tabIds = new Set(tabs.map((t) => t.id));
    const panelIds = new Set(panels.map((p) => p.id));

    assert.equal(tabs.length, visibleTabs.length, `expected ${visibleTabs.length} tabs for ${activeValue}`);
    assert.equal(panels.length, visibleTabs.length, `expected ${visibleTabs.length} panels for ${activeValue}`);

    const selectedTabs = tabs.filter((t) => t["aria-selected"] === "true");
    assert.equal(selectedTabs.length, 1, `expected exactly 1 selected tab for ${activeValue}`);

    for (const tab of tabs) {
      assert.ok(panelIds.has(tab["aria-controls"]), `tab ${tab.id} aria-controls must exist in DOM`);
    }
    for (const panel of panels) {
      assert.ok(tabIds.has(panel["aria-labelledby"]), `panel ${panel.id} aria-labelledby must exist in DOM`);
    }

    const activePanels = panels.filter((p) => p["data-state"] === "active");
    assert.equal(activePanels.length, 1, `expected exactly 1 active panel for ${activeValue}`);
    assert.equal(
      activePanels[0]["aria-labelledby"],
      selectedTabs[0].id,
      `active panel aria-labelledby must point to selected tab for ${activeValue}`,
    );
  }
});
