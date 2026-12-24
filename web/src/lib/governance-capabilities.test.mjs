import { auth, hasCapability, toCurrentUser } from "./auth.ts";
import {
  EMPTY_GOVERNANCE_CAPABILITIES,
  GOVERNANCE_ROLE_CAPABILITY_MATRIX,
  getGovernanceCapabilities,
} from "./governance-capabilities.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const ROLES = ["admin", "reviewer", "operator"];

const ADMIN_CAPABILITIES = {
  "governance.approvals.decide": true,
  "governance.audit.read": true,
  "governance.rules.write": true,
  "tasks.write": true,
};

const REVIEWER_CAPABILITIES = {
  "governance.approvals.decide": true,
  "governance.audit.read": true,
  "governance.rules.write": false,
  "tasks.write": false,
};

const OPERATOR_CAPABILITIES = {
  "governance.approvals.decide": false,
  "governance.audit.read": false,
  "governance.rules.write": false,
  "tasks.write": true,
};

test("getGovernanceCapabilities fails closed for unloaded, missing, loading, unverified, or unknown-role profiles", () => {
  assert.deepEqual(getGovernanceCapabilities(null), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.deepEqual(getGovernanceCapabilities(undefined), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.deepEqual(getGovernanceCapabilities({}), EMPTY_GOVERNANCE_CAPABILITIES);

  // Matches EMPTY_USER in use-current-user.ts where default role is "reviewer" with id: ""
  assert.deepEqual(
    getGovernanceCapabilities({ id: "", role: "reviewer", capabilities: REVIEWER_CAPABILITIES }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "unloaded EMPTY_USER with default role='reviewer' must fail closed",
  );
  assert.deepEqual(
    getGovernanceCapabilities({ id: "   ", role: "admin", capabilities: ADMIN_CAPABILITIES }),
    EMPTY_GOVERNANCE_CAPABILITIES,
  );
  assert.deepEqual(
    getGovernanceCapabilities({ id: "usr-admin-1", role: "admin", capabilities: ADMIN_CAPABILITIES, loading: true }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "loading user must fail closed until /api/auth/me resolves",
  );
  assert.deepEqual(
    getGovernanceCapabilities({
      id: "usr-unknown-1",
      role: /** @type {any} */ ("superadmin"),
      capabilities: ADMIN_CAPABILITIES,
    }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "unrecognized role must fail closed",
  );

  // Unverified profile normalized by toCurrentUser without a server capability manifest must fail closed
  const unverifiedAdmin = toCurrentUser({
    id: "usr-admin-unverified",
    name: "Admin",
    username: "admin",
    email: "admin@example.invalid",
    avatar: "",
    role: "admin",
  });
  assert.deepEqual(getGovernanceCapabilities(unverifiedAdmin), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.equal(hasCapability(unverifiedAdmin, "governance.rules.write"), false);

  // Unknown role normalized by toCurrentUser must fail closed even though role falls back to "reviewer"
  const unknownRoleEmptyCaps = toCurrentUser(
    /** @type {any} */ ({ id: "fixture", name: "stub", username: "stub", role: "future-role" }),
    {},
  );
  assert.equal(unknownRoleEmptyCaps.roleVerified, false);
  assert.deepEqual(getGovernanceCapabilities(unknownRoleEmptyCaps), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.equal(hasCapability(unknownRoleEmptyCaps, "governance.approvals.decide"), false);

  // Unknown role must stay disabled even if capability keys were somehow present
  const unknownRoleWithGrants = toCurrentUser(
    /** @type {any} */ ({ id: "fixture", name: "stub", username: "stub", role: "future-role" }),
    ADMIN_CAPABILITIES,
  );
  assert.equal(unknownRoleWithGrants.roleVerified, false);
  assert.deepEqual(getGovernanceCapabilities(unknownRoleWithGrants), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.equal(hasCapability(unknownRoleWithGrants, "governance.approvals.decide"), false);

  // Re-normalizing an already unverified CurrentUser preserves roleVerified: false
  const renormalized = toCurrentUser(unknownRoleWithGrants);
  assert.equal(renormalized.roleVerified, false);
  assert.deepEqual(getGovernanceCapabilities(renormalized), EMPTY_GOVERNANCE_CAPABILITIES);
});

test("getGovernanceCapabilities keeps empty and incomplete capability maps disabled for omitted grants", () => {
  for (const role of ROLES) {
    const emptyManifestUser = toCurrentUser(
      { id: `usr-${role}-empty`, name: role, username: role, email: "", avatar: "", role },
      {},
    );
    assert.deepEqual(getGovernanceCapabilities(emptyManifestUser), {
      loaded: true,
      canDecideApprovals: false,
      canExportApprovals: false,
      canViewGovernanceAudit: false,
      canManageGlobalRules: false,
      canManageJudgeConfig: false,
      canViewLLMProfiles: false,
    });
    assert.equal(hasCapability(emptyManifestUser, "governance.approvals.decide"), false);
    assert.equal(hasCapability(emptyManifestUser, "governance.audit.read"), false);
    assert.equal(hasCapability(emptyManifestUser, "governance.rules.write"), false);
    assert.equal(hasCapability(emptyManifestUser, "tasks.write"), false);
  }

  // Incomplete manifest: only governance.approvals.decide granted, all omitted grants stay disabled
  const partialAdmin = toCurrentUser(
    { id: "usr-admin-partial", name: "Admin", username: "admin", email: "", avatar: "", role: "admin" },
    { "governance.approvals.decide": true },
  );
  assert.deepEqual(getGovernanceCapabilities(partialAdmin), {
    loaded: true,
    canDecideApprovals: true,
    canExportApprovals: false,
    canViewGovernanceAudit: false,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: false,
  });
  assert.equal(hasCapability(partialAdmin, "governance.approvals.decide"), true);
  assert.equal(hasCapability(partialAdmin, "governance.audit.read"), false);
  assert.equal(hasCapability(partialAdmin, "governance.rules.write"), false);
  assert.equal(hasCapability(partialAdmin, "tasks.write"), false);
});

test("getGovernanceCapabilities maps verified admin, reviewer, and operator profiles through auth.fetchCurrentUser", async () => {
  const origFetch = globalThis.fetch;
  const origMock = process.env.NEXT_PUBLIC_MOCK;
  delete process.env.NEXT_PUBLIC_MOCK;

  const fixtures = [
    {
      role: "admin",
      capabilities: ADMIN_CAPABILITIES,
      expected: {
        loaded: true,
        canDecideApprovals: true,
        canExportApprovals: true,
        canViewGovernanceAudit: true,
        canManageGlobalRules: true,
        canManageJudgeConfig: true,
        canViewLLMProfiles: true,
      },
    },
    {
      role: "reviewer",
      capabilities: REVIEWER_CAPABILITIES,
      expected: {
        loaded: true,
        canDecideApprovals: true,
        canExportApprovals: true,
        canViewGovernanceAudit: true,
        canManageGlobalRules: false,
        canManageJudgeConfig: false,
        canViewLLMProfiles: false,
      },
    },
    {
      role: "operator",
      capabilities: OPERATOR_CAPABILITIES,
      expected: {
        loaded: true,
        canDecideApprovals: false,
        canExportApprovals: false,
        canViewGovernanceAudit: false,
        canManageGlobalRules: false,
        canManageJudgeConfig: false,
        canViewLLMProfiles: true,
      },
    },
    {
      role: "future-role",
      capabilities: {},
      expected: EMPTY_GOVERNANCE_CAPABILITIES,
    },
  ];

  try {
    for (const fixture of fixtures) {
      auth.clearCachedUser();
      globalThis.fetch = async (input) => {
        assert.equal(input, "/api/auth/me");
        return new Response(
          JSON.stringify({
            authenticated: true,
            user: {
              id: `usr-${fixture.role}-1`,
              username: `${fixture.role}.user`,
              display_name: fixture.role,
              email: `${fixture.role}@example.invalid`,
              role: fixture.role,
            },
            capabilities: fixture.capabilities,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      };

      const profile = await auth.fetchCurrentUser(true);
      assert.ok(profile, `expected profile for role=${fixture.role}`);
      const resolved = getGovernanceCapabilities(profile);
      assert.deepEqual(resolved, fixture.expected, `mismatch for fetched role=${fixture.role}`);
      assert.equal(resolved.canDecideApprovals, hasCapability(profile, "governance.approvals.decide"));
      assert.equal(resolved.canViewGovernanceAudit, hasCapability(profile, "governance.audit.read"));
      assert.equal(resolved.canManageGlobalRules, hasCapability(profile, "governance.rules.write"));
    }
  } finally {
    globalThis.fetch = origFetch;
    if (origMock !== undefined) process.env.NEXT_PUBLIC_MOCK = origMock;
    auth.clearCachedUser();
  }
});

test("getGovernanceCapabilities respects explicit server capability manifest denials without elevating role", () => {
  // Server manifest denying governance.audit.read must revoke canViewGovernanceAudit and canExportApprovals
  const deniedAuditReviewer = toCurrentUser(
    { id: "usr-reviewer-2", name: "Reviewer", username: "rev2", email: "", avatar: "", role: "reviewer" },
    { "governance.audit.read": false, "governance.approvals.decide": true },
  );
  const deniedAuditCaps = getGovernanceCapabilities(deniedAuditReviewer);
  assert.equal(deniedAuditCaps.canDecideApprovals, true);
  assert.equal(deniedAuditCaps.canViewGovernanceAudit, false);
  assert.equal(deniedAuditCaps.canExportApprovals, false);

  // Server manifest cannot elevate an operator into reviewer/admin capabilities
  const elevatedOperator = toCurrentUser(
    { id: "usr-operator-2", name: "Operator", username: "op2", email: "", avatar: "", role: "operator" },
    ADMIN_CAPABILITIES,
  );
  assert.deepEqual(getGovernanceCapabilities(elevatedOperator), {
    loaded: true,
    canDecideApprovals: false,
    canExportApprovals: false,
    canViewGovernanceAudit: false,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: true,
  });
});

test("static role-matrix check verifies client governance capabilities match server/rbac.go and server/server.go", () => {
  const rbacGo = readFileSync(new URL("../../../server/rbac.go", import.meta.url), "utf8");
  const serverGo = readFileSync(new URL("../../../server/server.go", import.meta.url), "utf8");

  // Parse role set definitions from server/rbac.go
  const roleSetRegex = /^\s*(roles\w+)\s*=\s*\[\]string\{([^}]+)\}/gm;
  const roleSets = new Map();
  for (const match of rbacGo.matchAll(roleSetRegex)) {
    const [, setName, body] = match;
    const members = [...body.matchAll(/db\.Role(Reviewer|Operator|Admin)/g)].map((m) => m[1].toLowerCase());
    roleSets.set(setName, new Set(members));
  }

  assert.ok(roleSets.has("rolesAll"), "server/rbac.go must define rolesAll");
  assert.ok(roleSets.has("rolesReviewerAdmin"), "server/rbac.go must define rolesReviewerAdmin");
  assert.ok(roleSets.has("rolesOperatorAdmin"), "server/rbac.go must define rolesOperatorAdmin");
  assert.ok(roleSets.has("rolesAdminOnly"), "server/rbac.go must define rolesAdminOnly");

  function getBackendRoleSet(routePattern) {
    const escaped = routePattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = serverGo.match(new RegExp(`rr\\.Handle\\("${escaped}",\\s*(roles\\w+),`));
    assert.ok(match, `Expected route "${routePattern}" in server/server.go`);
    const set = roleSets.get(match[1]);
    assert.ok(set, `Unknown role set "${match[1]}" for route "${routePattern}"`);
    return set;
  }

  const routeCapabilityBindings = [
    { capability: "canDecideApprovals", routes: ["POST /api/intercept/pending/{id}/decide"] },
    { capability: "canExportApprovals", routes: ["GET /api/intercept/history/export"] },
    { capability: "canViewGovernanceAudit", routes: ["GET /api/governance/audit-events"] },
    {
      capability: "canManageGlobalRules",
      routes: [
        "POST /api/intercept/rules",
        "PUT /api/intercept/rules/{id}",
        "DELETE /api/intercept/rules/{id}",
        "POST /api/intercept/rules/{id}/revoke",
        "POST /api/intercept/rules/{id}/toggle",
        "POST /api/asset-intercept/rules",
        "PUT /api/asset-intercept/rules/{id}",
        "DELETE /api/asset-intercept/rules/{id}",
        "POST /api/asset-intercept/rules/{id}/revoke",
        "POST /api/asset-intercept/rules/{id}/toggle",
        "PUT /api/intercept/tool-config",
      ],
    },
    { capability: "canManageJudgeConfig", routes: ["PUT /api/intercept/judge"] },
    { capability: "canViewLLMProfiles", routes: ["GET /api/llm/profiles"] },
  ];

  for (const { capability, routes } of routeCapabilityBindings) {
    for (const route of routes) {
      const backendAllowed = getBackendRoleSet(route);
      for (const role of ROLES) {
        const expected = backendAllowed.has(role);
        const actual = GOVERNANCE_ROLE_CAPABILITY_MATRIX[role][capability];
        assert.equal(
          actual,
          expected,
          `Mismatch for role="${role}" capability="${capability}" against backend route "${route}"`,
        );
      }
    }
  }
});

test("governance views wire useGovernanceCapabilities to gate controls and unauthorized fetches", () => {
  const approvalRecordsSource = readFileSync(new URL("../components/approval-records.tsx", import.meta.url), "utf8");
  const transcriptSource = readFileSync(new URL("../components/transcript.tsx", import.meta.url), "utf8");
  const interceptPageSource = readFileSync(new URL("../app/(main)/system/intercept/page.tsx", import.meta.url), "utf8");
  const assetInterceptPageSource = readFileSync(
    new URL("../app/(main)/system/intercept/assets/page.tsx", import.meta.url),
    "utf8",
  );
  const policyAuditLogSource = readFileSync(
    new URL("../components/governance/policy-audit-log.tsx", import.meta.url),
    "utf8",
  );

  // ApprovalRecords & ApprovalDetail
  assert.match(approvalRecordsSource, /useGovernanceCapabilities/);
  assert.match(approvalRecordsSource, /effectiveReadOnly\s*=\s*Boolean\(readOnly\)\s*\|\|\s*!canDecideApprovals/);
  assert.match(approvalRecordsSource, /\{canExportApprovals\s*\?/);

  // InterceptCard in transcript.tsx
  assert.match(transcriptSource, /useGovernanceCapabilities/);
  assert.match(transcriptSource, /canDecideApprovals\s*\?/);
  assert.match(transcriptSource, /readOnly=\{Boolean\(step\.inherited\)\s*\|\|\s*!canDecideApprovals\}/);

  // Global intercept page
  assert.match(interceptPageSource, /useGovernanceCapabilities/);
  assert.match(interceptPageSource, /canViewLLMProfiles\s*\?\s*api\.llmProfiles\(\)/);
  assert.match(interceptPageSource, /canManageJudgeConfig/);
  assert.match(interceptPageSource, /canManageGlobalRules/);
  assert.match(interceptPageSource, /canViewGovernanceAudit\s*\?[\s\S]*TabsTrigger value="audit"/);
  assert.match(interceptPageSource, /canViewGovernanceAudit\s*\?[\s\S]*TabsContent value="audit"/);

  // Asset intercept page
  assert.match(assetInterceptPageSource, /useGovernanceCapabilities/);
  assert.match(assetInterceptPageSource, /canManageGlobalRules/);
  assert.match(assetInterceptPageSource, /canViewGovernanceAudit\s*\?[\s\S]*TabsTrigger value="audit"/);
  assert.match(assetInterceptPageSource, /canViewGovernanceAudit\s*\?[\s\S]*TabsContent value="audit"/);

  // Policy audit log panel
  assert.match(policyAuditLogSource, /useGovernanceCapabilities/);
  assert.match(policyAuditLogSource, /if\s*\(!canViewGovernanceAudit\)\s*return;/);
});
