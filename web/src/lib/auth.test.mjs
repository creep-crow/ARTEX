import { auth } from "./auth.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("web auth client does not write tokens to localStorage, document.cookie, or URLs", () => {
  const authSource = readFileSync(new URL("./auth.ts", import.meta.url), "utf8");
  const apiSource = readFileSync(new URL("./api.ts", import.meta.url), "utf8");

  assert.equal(authSource.includes("localStorage"), false, "auth.ts must not access localStorage");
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
