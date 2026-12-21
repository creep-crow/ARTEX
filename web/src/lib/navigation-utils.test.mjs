import {
  buildTabUrl,
  getActiveSubItemUrl,
  isNestedPathMatch,
  normalizePathname,
  resolveTabParam,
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
