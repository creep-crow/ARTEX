import {
  EMPTY_GOVERNANCE_CAPABILITIES,
  GOVERNANCE_ROLE_CAPABILITY_MATRIX,
  getGovernanceCapabilities,
} from "./governance-capabilities.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const ROLES = ["admin", "reviewer", "operator"];

test("getGovernanceCapabilities fails closed for unloaded, missing, loading, or invalid users", () => {
  assert.deepEqual(getGovernanceCapabilities(null), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.deepEqual(getGovernanceCapabilities(undefined), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.deepEqual(getGovernanceCapabilities({}), EMPTY_GOVERNANCE_CAPABILITIES);

  // Matches EMPTY_USER in use-current-user.ts where default role is "reviewer" with id: ""
  assert.deepEqual(
    getGovernanceCapabilities({ id: "", role: "reviewer" }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "unloaded EMPTY_USER with default role='reviewer' must fail closed",
  );
  assert.deepEqual(getGovernanceCapabilities({ id: "   ", role: "admin" }), EMPTY_GOVERNANCE_CAPABILITIES);
  assert.deepEqual(
    getGovernanceCapabilities({ id: "usr-admin-1", role: "admin", loading: true }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "loading user must fail closed until /api/auth/me resolves",
  );
  assert.deepEqual(
    getGovernanceCapabilities({ id: "usr-unknown-1", role: /** @type {any} */ ("superadmin") }),
    EMPTY_GOVERNANCE_CAPABILITIES,
    "unrecognized role must fail closed",
  );
});

test("getGovernanceCapabilities maps verified admin, reviewer, and operator roles accurately", () => {
  assert.deepEqual(getGovernanceCapabilities({ id: "usr-admin-1", role: "admin" }), {
    loaded: true,
    canDecideApprovals: true,
    canExportApprovals: true,
    canViewGovernanceAudit: true,
    canManageGlobalRules: true,
    canManageJudgeConfig: true,
    canViewLLMProfiles: true,
  });

  assert.deepEqual(getGovernanceCapabilities({ id: "usr-reviewer-1", role: "reviewer" }), {
    loaded: true,
    canDecideApprovals: true,
    canExportApprovals: true,
    canViewGovernanceAudit: true,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: false,
  });

  assert.deepEqual(getGovernanceCapabilities({ id: "usr-operator-1", role: "operator" }), {
    loaded: true,
    canDecideApprovals: false,
    canExportApprovals: false,
    canViewGovernanceAudit: false,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: true,
  });
});

test("getGovernanceCapabilities respects explicit server capability manifest denials without elevating role", () => {
  // Server manifest denying governance.audit.read must revoke canViewGovernanceAudit
  assert.equal(
    getGovernanceCapabilities({
      id: "usr-reviewer-2",
      role: "reviewer",
      capabilities: { "governance.audit.read": false, "governance.approvals.decide": true },
    }).canViewGovernanceAudit,
    false,
  );

  // Server manifest cannot elevate an operator into reviewer/admin capabilities
  assert.deepEqual(
    getGovernanceCapabilities({
      id: "usr-operator-2",
      role: "operator",
      capabilities: {
        "governance.audit.read": true,
        "governance.approvals.decide": true,
        "governance.rules.write": true,
      },
    }),
    {
      loaded: true,
      canDecideApprovals: false,
      canExportApprovals: false,
      canViewGovernanceAudit: false,
      canManageGlobalRules: false,
      canManageJudgeConfig: false,
      canViewLLMProfiles: true,
    },
  );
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
