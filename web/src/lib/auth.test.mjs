import { auth } from "./auth.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("web auth client does not read or write tokens in localStorage or document.cookie", () => {
  const authSource = readFileSync(new URL("./auth.ts", import.meta.url), "utf8");
  const apiSource = readFileSync(new URL("./api.ts", import.meta.url), "utf8");

  assert.equal(
    /localStorage\??\.(getItem|setItem|clear)\b/.test(authSource),
    false,
    "auth.ts must never read, write, or clear all localStorage entries",
  );
  assert.match(
    authSource,
    /localStorage\??\.removeItem\(LEGACY_TOKEN_STORAGE_KEY\)/,
    "auth.ts must only remove the legacy artex_token localStorage key",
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
  id: "1",
  name: "ARTEX",
  username: "ARTEX",
  email: "",
  avatar: "",
  role: "operator",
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

function createTrackedStorage(initialEntries) {
  const store = new Map(Object.entries(initialEntries));
  const calls = { getItem: [], setItem: [], removeItem: [], clear: 0 };
  const storage = {
    getItem(key) {
      calls.getItem.push(key);
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      calls.setItem.push([key, String(value)]);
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
  };
  return { store, calls, storage };
}

function withMockWindow(windowDescriptor, fn) {
  const hadWindow = Object.hasOwn(globalThis, "window");
  const origDescriptor = hadWindow ? Object.getOwnPropertyDescriptor(globalThis, "window") : undefined;
  Object.defineProperty(globalThis, "window", {
    configurable: true,
    writable: true,
    value: windowDescriptor,
  });
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      if (hadWindow && origDescriptor) {
        Object.defineProperty(globalThis, "window", origDescriptor);
      } else {
        delete globalThis.window;
      }
    });
}

test("upgrade initial load removes legacy artex_token without reading/writing it or touching site preferences", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;

  const { store, calls, storage } = createTrackedStorage({
    artex_token: "synthetic-legacy-token-upgrade-001",
    theme_mode: "dark",
    artex_chat_send_mode: "cmd-enter",
  });

  globalThis.fetch = async (input) => {
    assert.equal(input, "/api/auth/me");
    return new Response(JSON.stringify({ authenticated: true, user: SAMPLE_USER }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    await withMockWindow({ localStorage: storage }, async () => {
      // Simulate fresh browser load after upgrading to cookie-based auth.
      const upgradedModule = await import("./auth.ts?case=upgrade-load");
      assert.equal(store.has("artex_token"), false, "legacy artex_token must be removed on initial load");
      assert.equal(store.get("theme_mode"), "dark", "other site preferences must remain intact");
      assert.equal(store.get("artex_chat_send_mode"), "cmd-enter", "chat preference must remain intact");
      assert.deepEqual(calls.removeItem, ["artex_token"]);
      assert.deepEqual(calls.getItem, [], "must not read legacy token back from localStorage");
      assert.deepEqual(calls.setItem, [], "must not re-save token to localStorage");
      assert.equal(calls.clear, 0, "must not call localStorage.clear()");

      // Re-seed legacy key and verify fetchCurrentUser also cleans it up without touching preferences.
      store.set("artex_token", "synthetic-legacy-token-upgrade-002");
      const user = await upgradedModule.auth.fetchCurrentUser(true);
      assert.deepEqual(user, SAMPLE_USER);
      assert.equal(store.has("artex_token"), false, "fetchCurrentUser must remove legacy artex_token");
      assert.equal(store.get("theme_mode"), "dark");
      assert.equal(store.get("artex_chat_send_mode"), "cmd-enter");
      assert.deepEqual(calls.getItem, []);
      assert.deepEqual(calls.setItem, []);
      assert.equal(calls.clear, 0);
    });
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("confirmed auth.logout removes legacy artex_token while preserving other site preferences", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;
  auth.setCachedUser(SAMPLE_USER);

  const { store, calls, storage } = createTrackedStorage({
    artex_token: "synthetic-legacy-token-logout-001",
    theme_preset: "default",
    artex_chat_send_mode: "enter",
  });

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
      assert.equal(auth.getCachedUser(), null);
      assert.equal(store.has("artex_token"), false, "legacy artex_token must be removed on logout");
      assert.equal(store.get("theme_preset"), "default", "other site preferences must remain intact");
      assert.equal(store.get("artex_chat_send_mode"), "enter", "chat preference must remain intact");
      assert.deepEqual(calls.removeItem, ["artex_token"]);
      assert.deepEqual(calls.getItem, [], "logout must not read legacy token back");
      assert.deepEqual(calls.setItem, [], "logout must not write token to localStorage");
      assert.equal(calls.clear, 0, "logout must not call localStorage.clear()");
    });
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("disabled or throwing localStorage does not break initial load, fetchCurrentUser, or logout", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;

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

  // Case 1: Accessing window.localStorage itself throws SecurityError.
  const restrictedWindow = {};
  Object.defineProperty(restrictedWindow, "localStorage", {
    configurable: true,
    get() {
      throw new DOMException("Access is denied for this document.", "SecurityError");
    },
  });

  // Case 2: localStorage.removeItem throws SecurityError.
  const throwingRemoveWindow = {
    localStorage: {
      removeItem() {
        throw new DOMException("The operation is insecure.", "SecurityError");
      },
    },
  };

  try {
    await withMockWindow(restrictedWindow, async () => {
      const mod = await import("./auth.ts?case=disabled-storage-getter");
      const user = await mod.auth.fetchCurrentUser(true);
      assert.deepEqual(user, SAMPLE_USER);
      await mod.auth.logout();
      assert.equal(mod.auth.getCachedUser(), null);
    });

    await withMockWindow(throwingRemoveWindow, async () => {
      const mod = await import("./auth.ts?case=disabled-storage-remove");
      const user = await mod.auth.fetchCurrentUser(true);
      assert.deepEqual(user, SAMPLE_USER);
      await mod.auth.logout();
      assert.equal(mod.auth.getCachedUser(), null);
    });
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});
