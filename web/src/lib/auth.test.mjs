import { ALL_CAPABILITIES, auth, clearLegacyStoredToken, formatRoleLabel, hasCapability } from "./auth.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("web auth client does not read or write tokens in localStorage, document.cookie, or URLs", () => {
  const authSource = readFileSync(new URL("./auth.ts", import.meta.url), "utf8");
  const apiSource = readFileSync(new URL("./api.ts", import.meta.url), "utf8");

  assert.equal(
    /localStorage\??\.(getItem|setItem|clear)\s*\(/.test(authSource),
    false,
    "auth.ts must not read, write, or clear localStorage (only removeItem for legacy artex_token cleanup)",
  );
  assert.match(
    authSource,
    /localStorage\?\.removeItem\(LEGACY_TOKEN_KEY\)/,
    "auth.ts must remove legacy artex_token key from localStorage",
  );
  assert.equal(authSource.includes("document.cookie"), false, "auth.ts must not write document.cookie");
  assert.equal(apiSource.includes("localStorage"), false, "api.ts must not access localStorage");
  assert.equal(apiSource.includes("document.cookie"), false, "api.ts must not write document.cookie");
  assert.equal(apiSource.includes("token="), false, "api.ts must not append ?token= to URLs");
  assert.match(apiSource, /credentials:\s*"same-origin"/, "api.ts must send same-origin cookies on fetch calls");
});

test("auth endpoints use /api/auth/me and /api/auth/logout with same-origin credentials", () => {
  const authSource = readFileSync(new URL("./auth.ts", import.meta.url), "utf8");
  assert.match(authSource, /\/api\/auth\/me/);
  assert.match(authSource, /\/api\/auth\/logout/);
  assert.match(authSource, /credentials:\s*"same-origin"/);
});

const SAMPLE_USER = {
  id: "usr-reviewer-1",
  name: "Alice Reviewer",
  username: "reviewer.alice",
  email: "reviewer.alice@example.invalid",
  avatar: "",
  role: "reviewer",
};

test("auth.logout rejects on HTTP 503 without clearing cached user and allows retry", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;
  auth.setCachedUser(SAMPLE_USER);

  let attempts = 0;
  globalThis.fetch = async (input, init) => {
    attempts += 1;
    assert.equal(input, "/api/auth/logout");
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    if (attempts === 1) {
      return new Response(JSON.stringify({ error: "数据源暂时不可用，请稍后重试" }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    await assert.rejects(() => auth.logout(), /数据源暂时不可用/);
    assert.deepEqual(auth.getCachedUser(), SAMPLE_USER, "cachedUser must remain intact when logout is unconfirmed");

    await auth.logout();
    assert.equal(auth.getCachedUser(), null, "cachedUser must be cleared after confirmed logout retry");
    assert.equal(attempts, 2);
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("auth.logout rejects on network error without clearing cached user and allows retry", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;
  auth.setCachedUser(SAMPLE_USER);

  let attempts = 0;
  globalThis.fetch = async () => {
    attempts += 1;
    if (attempts === 1) {
      throw new TypeError("fetch failed");
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    await assert.rejects(() => auth.logout(), /无法连接到服务.*重试/);
    assert.deepEqual(auth.getCachedUser(), SAMPLE_USER, "cachedUser must remain intact on network error");

    await auth.logout();
    assert.equal(auth.getCachedUser(), null, "cachedUser must be cleared after confirmed logout retry");
    assert.equal(attempts, 2);
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("nav-user surfaces logout errors and supports retry instead of redirecting unconditionally", () => {
  const navUserSource = readFileSync(
    new URL("../app/(main)/_components/sidebar/nav-user.tsx", import.meta.url),
    "utf8",
  );
  assert.match(navUserSource, /toast\.error/);
  assert.match(navUserSource, /重试/);
  assert.match(
    navUserSource,
    /try\s*\{[\s\S]*await auth\.logout\(\);[\s\S]*window\.location\.href\s*=\s*"\/login";[\s\S]*\}\s*catch/,
  );
});

function createSpyStorage(initialEntries) {
  const store = new Map(Object.entries(initialEntries));
  const calls = { getItem: 0, setItem: 0, clear: 0, removeItem: [] };
  return {
    store,
    calls,
    storage: {
      getItem(key) {
        calls.getItem += 1;
        return store.has(key) ? store.get(key) : null;
      },
      setItem(key, value) {
        calls.setItem += 1;
        store.set(key, String(value));
      },
      removeItem(key) {
        calls.removeItem.push(key);
        store.delete(key);
      },
      clear() {
        calls.clear += 1;
        store.clear();
      },
    },
  };
}

function withMockWindow(windowValue, fn) {
  const hadWindow = Object.hasOwn(globalThis, "window");
  const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "window", {
    value: windowValue,
    configurable: true,
    writable: true,
  });
  const restore = () => {
    if (hadWindow && prevDescriptor) {
      Object.defineProperty(globalThis, "window", prevDescriptor);
    } else {
      delete globalThis.window;
    }
  };
  try {
    const result = fn();
    if (result && typeof result.then === "function") {
      return result.finally(restore);
    }
    restore();
    return result;
  } catch (err) {
    restore();
    throw err;
  }
}

test("upgrade first load removes legacy artex_token without reading/re-saving and preserves site preferences", async () => {
  const { store, calls, storage } = createSpyStorage({
    artex_token: "synthetic-legacy-token-upgrade-001",
    theme_mode: "dark",
    artex_chat_send_mode: "ctrl-enter",
  });

  await withMockWindow({ localStorage: storage }, async () => {
    // 1. Fresh module load (first load after upgrade)
    await import(`./auth.ts?upgrade-cleanup-check=${Date.now()}`);
    assert.equal(store.has("artex_token"), false, "module load must remove legacy artex_token");
    assert.equal(store.get("theme_mode"), "dark", "other site preferences must be preserved");
    assert.equal(store.get("artex_chat_send_mode"), "ctrl-enter", "chat send mode preference must be preserved");
    assert.equal(calls.getItem, 0, "must not read back legacy token");
    assert.equal(calls.setItem, 0, "must not re-save token");
    assert.equal(calls.clear, 0, "must not clear entire localStorage");
    assert.deepEqual(calls.removeItem, ["artex_token"]);

    // 2. Also cleans up on fetchCurrentUser() if legacy key was still present
    store.set("artex_token", "synthetic-legacy-token-upgrade-002");
    const origFetch = globalThis.fetch;
    const origMock = process.env.NEXT_PUBLIC_MOCK;
    delete process.env.NEXT_PUBLIC_MOCK;
    auth.clearCachedUser();
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ authenticated: true, user: SAMPLE_USER }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    try {
      const user = await auth.fetchCurrentUser(true);
      assert.equal(user?.id, SAMPLE_USER.id);
      assert.equal(store.has("artex_token"), false, "fetchCurrentUser must remove legacy artex_token");
      assert.equal(store.get("theme_mode"), "dark");
      assert.equal(store.get("artex_chat_send_mode"), "ctrl-enter");
      assert.equal(calls.getItem, 0);
      assert.equal(calls.setItem, 0);
      assert.equal(calls.clear, 0);
    } finally {
      globalThis.fetch = origFetch;
      if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
      auth.clearCachedUser();
    }
  });
});

test("logout removes legacy artex_token without reading/re-saving and preserves site preferences", async () => {
  const { store, calls, storage } = createSpyStorage({
    artex_token: "synthetic-legacy-token-logout-001",
    theme_mode: "light",
    artex_chat_send_mode: "enter",
  });

  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;
  auth.setCachedUser(SAMPLE_USER);
  globalThis.fetch = async (input, init) => {
    assert.equal(input, "/api/auth/logout");
    assert.equal(init?.method, "POST");
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    await withMockWindow({ localStorage: storage }, async () => {
      await auth.logout();
      assert.equal(auth.getCachedUser(), null, "cachedUser must be cleared after logout");
      assert.equal(store.has("artex_token"), false, "logout must remove legacy artex_token");
      assert.equal(store.get("theme_mode"), "light", "theme preference must be preserved");
      assert.equal(store.get("artex_chat_send_mode"), "enter", "chat preference must be preserved");
      assert.equal(calls.getItem, 0, "logout must not read back legacy token");
      assert.equal(calls.setItem, 0, "logout must not re-save token");
      assert.equal(calls.clear, 0, "logout must not clear entire localStorage");
      assert.deepEqual(calls.removeItem, ["artex_token"]);
    });
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("upgrade load and logout succeed cleanly when browser disables localStorage", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;

  // Case A: accessing window.localStorage getter throws SecurityError
  const restrictedWindow = {};
  Object.defineProperty(restrictedWindow, "localStorage", {
    get() {
      throw new DOMException("The operation is insecure.", "SecurityError");
    },
    configurable: true,
  });

  try {
    await withMockWindow(restrictedWindow, async () => {
      assert.doesNotThrow(() => clearLegacyStoredToken());

      globalThis.fetch = async (input) => {
        if (input === "/api/auth/me") {
          return new Response(JSON.stringify({ authenticated: true, user: SAMPLE_USER }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      };

      const user = await auth.fetchCurrentUser(true);
      assert.equal(user?.id, SAMPLE_USER.id);

      await auth.logout();
      assert.equal(auth.getCachedUser(), null);
    });

    // Case B: localStorage.removeItem throws
    const throwingStorageWindow = {
      localStorage: {
        removeItem() {
          throw new Error("localStorage disabled");
        },
      },
    };
    await withMockWindow(throwingStorageWindow, async () => {
      assert.doesNotThrow(() => clearLegacyStoredToken());
      auth.setCachedUser(SAMPLE_USER);
      await auth.logout();
      assert.equal(auth.getCachedUser(), null);
    });
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("fetchCurrentUser stores capability manifest and hasCapability denies by default", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;
  auth.clearCachedUser();

  let meCalls = 0;
  globalThis.fetch = async (input) => {
    meCalls += 1;
    assert.equal(input, "/api/auth/me");
    return new Response(
      JSON.stringify({
        authenticated: true,
        user: {
          id: "usr-op-1",
          username: "op.one",
          display_name: "Operator One",
          email: "op@example.invalid",
          role: "operator",
        },
        capabilities: {
          "settings.write": false,
          "updates.read": false,
          "users.manage": false,
          "traffic.rewrite_rules.write": false,
          "governance.audit.read": false,
          "tasks.write": true,
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  try {
    // Deny by default before hydration / when loading or missing capabilities
    assert.equal(hasCapability(null, "settings.write"), false);
    assert.equal(hasCapability({ id: "", capabilities: { "settings.write": true } }, "settings.write"), false);
    assert.equal(hasCapability(SAMPLE_USER, "settings.write"), false);

    // setCachedUser without capabilities should still trigger /api/auth/me on fetchCurrentUser()
    auth.setCachedUser(SAMPLE_USER);
    const hydrated = await auth.fetchCurrentUser();
    assert.equal(meCalls, 1);
    assert.equal(hydrated?.role, "operator");
    assert.equal(hasCapability(hydrated, "tasks.write"), true);
    assert.equal(hasCapability(hydrated, "settings.write"), false);
    assert.equal(hasCapability(hydrated, "updates.read"), false);
    assert.equal(hasCapability(hydrated, "governance.audit.read"), false);

    // Subsequent fetchCurrentUser() uses cached user with capabilities without refetching
    const cachedAgain = await auth.fetchCurrentUser();
    assert.equal(meCalls, 1);
    assert.equal(cachedAgain?.id, "usr-op-1");

    assert.equal(formatRoleLabel("admin"), "管理员 (admin)");
    assert.equal(formatRoleLabel("operator"), "运维 (operator)");
    assert.equal(formatRoleLabel("reviewer"), "审阅者 (reviewer)");
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("navigation, update checks, settings, rewrite rules, and policy audit log enforce capability guards", () => {
  const sidebarSource = readFileSync(
    new URL("../app/(main)/_components/sidebar/app-sidebar.tsx", import.meta.url),
    "utf8",
  );
  const searchSource = readFileSync(
    new URL("../app/(main)/_components/sidebar/search-dialog.tsx", import.meta.url),
    "utf8",
  );
  const updateBadgeSource = readFileSync(
    new URL("../app/(main)/_components/update-badge.tsx", import.meta.url),
    "utf8",
  );
  const updateCardSource = readFileSync(
    new URL("../app/(main)/system/settings/_components/update-card.tsx", import.meta.url),
    "utf8",
  );
  const settingsSource = readFileSync(new URL("../app/(main)/system/settings/page.tsx", import.meta.url), "utf8");
  const rulesPanelSource = readFileSync(
    new URL("../components/match-replace-rules-panel.tsx", import.meta.url),
    "utf8",
  );
  const auditPanelSource = readFileSync(
    new URL("../components/governance/policy-audit-log.tsx", import.meta.url),
    "utf8",
  );

  assert.match(sidebarSource, /can\("users\.manage"\)/);
  assert.match(searchSource, /can\("users\.manage"\)/);
  assert.match(updateBadgeSource, /can\("updates\.read"\)/);
  assert.match(updateCardSource, /can\("updates\.read"\)/);
  assert.match(updateCardSource, /can\("updates\.write"\)/);
  assert.match(settingsSource, /can\("settings\.write"\)/);
  assert.match(settingsSource, /PermissionNotice/);
  assert.match(rulesPanelSource, /PermissionNotice/);
  assert.match(rulesPanelSource, /canManage = false/);
  assert.match(auditPanelSource, /RequirePermission/);
  assert.match(auditPanelSource, /capability="governance\.audit\.read"/);
  assert.match(auditPanelSource, /PermissionNotice/);
});

function walkSourceFiles(dir, predicate) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkSourceFiles(full, predicate));
    } else if (entry.isFile() && predicate(full)) {
      results.push(full);
    }
  }
  return results;
}

test("all 15 capabilities in ALL_CAPABILITIES have at least one active UI consumer outside auth.ts", () => {
  const srcRoot = fileURLToPath(new URL("..", import.meta.url));
  const uiDirs = [join(srcRoot, "app"), join(srcRoot, "components")];
  const uiFiles = uiDirs.flatMap((dir) =>
    walkSourceFiles(dir, (file) => /\.(ts|tsx)$/.test(file) && !file.endsWith(".test.ts")),
  );
  const combinedUiSource = uiFiles.map((file) => readFileSync(file, "utf8")).join("\n");

  const missing = ALL_CAPABILITIES.filter((cap) => !combinedUiSource.includes(`"${cap}"`));
  assert.deepEqual(
    missing,
    [],
    `Every capability in ALL_CAPABILITIES must be referenced by at least one UI guard outside auth.ts; missing: ${missing.join(", ")}`,
  );
});

test("page components do not hardcode user role string checks for permissions", () => {
  const appRoot = fileURLToPath(new URL("../app", import.meta.url));
  const pageFiles = walkSourceFiles(appRoot, (file) => /\/page\.tsx$/.test(file));
  const hardcodedRolePattern = /\b(?:currentUser|user)\.role\s*[!=]==?\s*["'](?:admin|operator|reviewer)["']/;
  const offending = [];

  for (const file of pageFiles) {
    const source = readFileSync(file, "utf8");
    if (hardcodedRolePattern.test(source)) {
      offending.push(file);
    }
  }

  assert.deepEqual(
    offending,
    [],
    `Page components must check capabilities via currentUser.can(...) instead of hardcoding role strings: ${offending.join(", ")}`,
  );
});

test("core workflows (traffic, intercept, approvals, tasks, assets, sync import, findings) wire capability guards and PermissionNotice", () => {
  const trafficSource = readFileSync(new URL("../app/(main)/function/traffic/page.tsx", import.meta.url), "utf8");
  const interceptSource = readFileSync(new URL("../app/(main)/system/intercept/page.tsx", import.meta.url), "utf8");
  const approvalsSource = readFileSync(new URL("../components/approval-records.tsx", import.meta.url), "utf8");
  const tasksSource = readFileSync(new URL("../app/(main)/function/tasks/page.tsx", import.meta.url), "utf8");
  const assetsSource = readFileSync(new URL("../app/(main)/function/assets/page.tsx", import.meta.url), "utf8");
  const importPanelSource = readFileSync(
    new URL("../app/(main)/function/sync/file-import-panel.tsx", import.meta.url),
    "utf8",
  );
  const findingsSource = readFileSync(new URL("../app/(main)/function/findings/page.tsx", import.meta.url), "utf8");
  const findingDetailSource = readFileSync(
    new URL("../app/(main)/function/findings/detail/page.tsx", import.meta.url),
    "utf8",
  );

  assert.match(trafficSource, /can\("traffic\.delete"\)/);
  assert.match(trafficSource, /can\("traffic\.delete_all"\)/);
  assert.match(trafficSource, /can\("traffic\.presets\.write"\)/);
  assert.match(trafficSource, /PermissionNotice/);

  assert.match(interceptSource, /can\("governance\.rules\.write"\)/);
  assert.match(interceptSource, /PermissionNotice/);

  assert.match(approvalsSource, /can\("governance\.approvals\.decide"\)/);
  assert.match(approvalsSource, /PermissionNotice/);

  assert.match(tasksSource, /can\("tasks\.write"\)/);
  assert.match(tasksSource, /can\("tasks\.rewrite_rules\.write"\)/);
  assert.match(tasksSource, /PermissionNotice/);

  assert.match(assetsSource, /can\("assets\.write"\)/);
  assert.match(assetsSource, /PermissionNotice/);

  assert.match(importPanelSource, /can\("assets\.write"\)/);
  assert.match(importPanelSource, /PermissionNotice/);

  assert.match(findingsSource, /can\("findings\.write"\)/);
  assert.match(findingsSource, /PermissionNotice/);
  assert.match(findingDetailSource, /can\("findings\.write"\)/);
  assert.match(findingDetailSource, /PermissionNotice/);
});
