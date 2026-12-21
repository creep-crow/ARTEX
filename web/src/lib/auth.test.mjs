import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("web auth client does not write tokens to localStorage or document.cookie", () => {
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
