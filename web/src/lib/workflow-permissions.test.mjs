import { hasCapability, toCurrentUser } from "./auth.ts";
import {
  canEditFindingRecord,
  canExecuteTrafficDelete,
  resolveAssetsPermissions,
  resolveFindingsPermissions,
  resolveTasksPermissions,
  resolveTrafficPermissions,
} from "./workflow-permissions.ts";
import assert from "node:assert/strict";
import test from "node:test";

const ADMIN_USER = {
  id: "usr-admin-1",
  role: "admin",
  capabilities: {
    "settings.write": true,
    "updates.read": true,
    "updates.write": true,
    "users.manage": true,
    "traffic.rewrite_rules.write": true,
    "governance.audit.read": true,
    "governance.approvals.decide": true,
    "governance.rules.write": true,
    "tasks.write": true,
    "tasks.rewrite_rules.write": true,
    "assets.write": true,
    "findings.write": true,
    "traffic.presets.write": true,
    "traffic.repeater.write": true,
    "traffic.delete": true,
    "traffic.delete_all": true,
  },
};

const OPERATOR_USER = {
  id: "usr-op-1",
  role: "operator",
  capabilities: {
    "settings.write": false,
    "updates.read": false,
    "updates.write": false,
    "users.manage": false,
    "traffic.rewrite_rules.write": false,
    "governance.audit.read": false,
    "governance.approvals.decide": false,
    "governance.rules.write": false,
    "tasks.write": true,
    "tasks.rewrite_rules.write": true,
    "assets.write": true,
    "findings.write": true,
    "traffic.presets.write": true,
    "traffic.repeater.write": true,
    "traffic.delete": true,
    "traffic.delete_all": false,
  },
};

const REVIEWER_USER = {
  id: "usr-rev-1",
  role: "reviewer",
  capabilities: {
    "settings.write": false,
    "updates.read": false,
    "updates.write": false,
    "users.manage": false,
    "traffic.rewrite_rules.write": false,
    "governance.audit.read": true,
    "governance.approvals.decide": true,
    "governance.rules.write": false,
    "tasks.write": false,
    "tasks.rewrite_rules.write": false,
    "assets.write": false,
    "findings.write": false,
    "traffic.presets.write": false,
    "traffic.repeater.write": false,
    "traffic.delete": false,
    "traffic.delete_all": false,
  },
};

test("all workflow resolvers fail closed while loading without flashing read-only banners", () => {
  const traffic = resolveTrafficPermissions(ADMIN_USER, true);
  assert.deepEqual(traffic, {
    canManageRewriteRules: false,
    canWriteSettings: false,
    canDeleteTraffic: false,
    canDeleteAllTraffic: false,
    canWritePresets: false,
    canUseRepeater: false,
    showPermissionNotice: false,
  });

  const tasks = resolveTasksPermissions(ADMIN_USER, true);
  assert.deepEqual(tasks, {
    canWriteTasks: false,
    canWriteTaskRewriteRules: false,
    canWriteSettings: false,
    isReadOnly: false,
    isRewriteRulesReadOnly: false,
  });

  const assets = resolveAssetsPermissions(ADMIN_USER, true);
  assert.deepEqual(assets, {
    canWriteAssets: false,
    isReadOnly: false,
  });

  const findings = resolveFindingsPermissions(ADMIN_USER, true);
  assert.deepEqual(findings, {
    canWriteFindings: false,
    isReadOnly: true,
    showReadOnlyNotice: false,
  });
});

test("all workflow resolvers fail closed for null, unloaded (empty id), or missing-capabilities users", () => {
  const unloadedUsers = [
    null,
    undefined,
    { id: "", role: "admin", capabilities: ADMIN_USER.capabilities },
    { id: "u1", role: "admin" },
  ];

  for (const user of unloadedUsers) {
    const traffic = resolveTrafficPermissions(user, false);
    assert.equal(traffic.canDeleteTraffic, false);
    assert.equal(traffic.canDeleteAllTraffic, false);
    assert.equal(traffic.canWritePresets, false);
    assert.equal(traffic.canManageRewriteRules, false);
    assert.equal(traffic.showPermissionNotice, true);

    const tasks = resolveTasksPermissions(user, false);
    assert.equal(tasks.canWriteTasks, false);
    assert.equal(tasks.canWriteTaskRewriteRules, false);
    assert.equal(tasks.canWriteSettings, false);
    assert.equal(tasks.isReadOnly, true);
    assert.equal(tasks.isRewriteRulesReadOnly, true);

    const assets = resolveAssetsPermissions(user, false);
    assert.equal(assets.canWriteAssets, false);
    assert.equal(assets.isReadOnly, true);

    const findings = resolveFindingsPermissions(user, false);
    assert.equal(findings.canWriteFindings, false);
    assert.equal(findings.isReadOnly, true);
    assert.equal(findings.showReadOnlyNotice, true);
  }
});

test("traffic permissions distinguish reviewer (read-only), operator (host delete only), and admin (full purge)", () => {
  const reviewer = resolveTrafficPermissions(REVIEWER_USER, false);
  assert.equal(reviewer.canDeleteTraffic, false);
  assert.equal(reviewer.canDeleteAllTraffic, false);
  assert.equal(reviewer.canWritePresets, false);
  assert.equal(reviewer.canUseRepeater, false);
  assert.equal(reviewer.canManageRewriteRules, false);
  assert.equal(reviewer.showPermissionNotice, true);
  assert.equal(canExecuteTrafficDelete("filter", reviewer), false);
  assert.equal(canExecuteTrafficDelete("selected", reviewer), false);
  assert.equal(canExecuteTrafficDelete("all", reviewer), false);

  const operator = resolveTrafficPermissions(OPERATOR_USER, false);
  assert.equal(operator.canDeleteTraffic, true);
  assert.equal(operator.canDeleteAllTraffic, false);
  assert.equal(operator.canWritePresets, true);
  assert.equal(operator.canUseRepeater, true);
  assert.equal(operator.canManageRewriteRules, false);
  assert.equal(operator.canWriteSettings, false);
  assert.equal(operator.showPermissionNotice, true);
  assert.equal(canExecuteTrafficDelete("filter", operator), true);
  assert.equal(canExecuteTrafficDelete("selected", operator), true);
  assert.equal(canExecuteTrafficDelete("all", operator), false);

  const admin = resolveTrafficPermissions(ADMIN_USER, false);
  assert.equal(admin.canDeleteTraffic, true);
  assert.equal(admin.canDeleteAllTraffic, true);
  assert.equal(admin.canWritePresets, true);
  assert.equal(admin.canUseRepeater, true);
  assert.equal(admin.canManageRewriteRules, true);
  assert.equal(admin.canWriteSettings, true);
  assert.equal(admin.showPermissionNotice, false);
  assert.equal(canExecuteTrafficDelete("filter", admin), true);
  assert.equal(canExecuteTrafficDelete("selected", admin), true);
  assert.equal(canExecuteTrafficDelete("all", admin), true);
});

test("tasks, assets/sync, and findings permissions respect capability manifests and inherited findings", () => {
  // Tasks
  assert.deepEqual(resolveTasksPermissions(REVIEWER_USER, false), {
    canWriteTasks: false,
    canWriteTaskRewriteRules: false,
    canWriteSettings: false,
    isReadOnly: true,
    isRewriteRulesReadOnly: true,
  });
  assert.deepEqual(resolveTasksPermissions(OPERATOR_USER, false), {
    canWriteTasks: true,
    canWriteTaskRewriteRules: true,
    canWriteSettings: false,
    isReadOnly: false,
    isRewriteRulesReadOnly: false,
  });
  assert.deepEqual(resolveTasksPermissions(ADMIN_USER, false), {
    canWriteTasks: true,
    canWriteTaskRewriteRules: true,
    canWriteSettings: true,
    isReadOnly: false,
    isRewriteRulesReadOnly: false,
  });

  // Independent capability override: tasks.write without tasks.rewrite_rules.write
  const partialTaskUser = {
    id: "usr-partial-1",
    role: "operator",
    capabilities: { ...OPERATOR_USER.capabilities, "tasks.rewrite_rules.write": false },
  };
  const partialTasks = resolveTasksPermissions(partialTaskUser, false);
  assert.equal(partialTasks.canWriteTasks, true);
  assert.equal(partialTasks.isReadOnly, false);
  assert.equal(partialTasks.canWriteTaskRewriteRules, false);
  assert.equal(partialTasks.isRewriteRulesReadOnly, true);

  // Assets & sync import
  assert.deepEqual(resolveAssetsPermissions(REVIEWER_USER, false), { canWriteAssets: false, isReadOnly: true });
  assert.deepEqual(resolveAssetsPermissions(OPERATOR_USER, false), { canWriteAssets: true, isReadOnly: false });
  assert.deepEqual(resolveAssetsPermissions(ADMIN_USER, false), { canWriteAssets: true, isReadOnly: false });

  // Findings & inherited finding read-only rule
  const reviewerFindings = resolveFindingsPermissions(REVIEWER_USER, false);
  assert.deepEqual(reviewerFindings, { canWriteFindings: false, isReadOnly: true, showReadOnlyNotice: true });
  assert.equal(canEditFindingRecord({ inherited: false }, reviewerFindings.canWriteFindings), false);

  const operatorFindings = resolveFindingsPermissions(OPERATOR_USER, false);
  assert.deepEqual(operatorFindings, { canWriteFindings: true, isReadOnly: false, showReadOnlyNotice: false });
  assert.equal(canEditFindingRecord({ inherited: false }, operatorFindings.canWriteFindings), true);
  assert.equal(canEditFindingRecord({ inherited: true }, operatorFindings.canWriteFindings), false);
  assert.equal(canEditFindingRecord(null, operatorFindings.canWriteFindings), false);
});

test("all workflow resolvers fail closed for unverified normalized roles, blank ids, and inherited capability keys", () => {
  const futureRoleUser = toCurrentUser(
    /** @type {any} */ ({ id: "fixture", name: "stub", username: "stub", role: "future-role" }),
    {
      "tasks.write": true,
      "tasks.rewrite_rules.write": true,
      "settings.write": true,
      "assets.write": true,
      "findings.write": true,
      "traffic.delete": true,
      "traffic.delete_all": true,
      "traffic.presets.write": true,
      "traffic.rewrite_rules.write": true,
    },
  );
  assert.equal(futureRoleUser.roleVerified, false);
  assert.equal(hasCapability(futureRoleUser, "tasks.write"), false);

  const inheritedCaps = Object.assign(Object.create({ "tasks.write": true, "assets.write": true }), {});
  const inheritedCapsUser = {
    id: "usr-proto-1",
    role: "operator",
    capabilities: inheritedCaps,
  };
  assert.equal(hasCapability(inheritedCapsUser, "tasks.write"), false);

  const blankIdUser = {
    id: "   ",
    role: "admin",
    capabilities: ADMIN_USER.capabilities,
  };
  assert.equal(hasCapability(blankIdUser, "tasks.write"), false);

  for (const user of [futureRoleUser, inheritedCapsUser, blankIdUser]) {
    const tasks = resolveTasksPermissions(user, false);
    assert.equal(tasks.canWriteTasks, false);
    assert.equal(tasks.canWriteTaskRewriteRules, false);
    assert.equal(tasks.canWriteSettings, false);
    assert.equal(tasks.isReadOnly, true);
    assert.equal(tasks.isRewriteRulesReadOnly, true);

    const traffic = resolveTrafficPermissions(user, false);
    assert.equal(traffic.canDeleteTraffic, false);
    assert.equal(traffic.canDeleteAllTraffic, false);
    assert.equal(traffic.canWritePresets, false);
    assert.equal(traffic.canManageRewriteRules, false);
    assert.equal(traffic.canWriteSettings, false);
    assert.equal(traffic.showPermissionNotice, true);

    const assets = resolveAssetsPermissions(user, false);
    assert.equal(assets.canWriteAssets, false);
    assert.equal(assets.isReadOnly, true);

    const findings = resolveFindingsPermissions(user, false);
    assert.equal(findings.canWriteFindings, false);
    assert.equal(findings.isReadOnly, true);
    assert.equal(findings.showReadOnlyNotice, true);
  }
});
