import type { CapabilityMap, CurrentUser } from "@/lib/auth";
import type { UserRole } from "@/lib/types";

export interface GovernanceCapabilities {
  loaded: boolean;
  canDecideApprovals: boolean;
  canExportApprovals: boolean;
  canViewGovernanceAudit: boolean;
  canManageGlobalRules: boolean;
  canManageJudgeConfig: boolean;
  canViewLLMProfiles: boolean;
}

export type GovernanceCapabilityUser = Partial<Pick<CurrentUser, "id" | "role" | "roleVerified" | "capabilities">> & {
  loading?: boolean;
};

type RoleGovernanceCapabilities = Omit<GovernanceCapabilities, "loaded">;

/**
 * Client-side governance UI capability matrix mirroring backend RBAC routes in
 * `server/rbac.go` and `server/server.go`.
 *
 * Client-side UI gating is for usability only and never replaces server-side
 * RBAC enforcement.
 */
export const GOVERNANCE_ROLE_CAPABILITY_MATRIX: Readonly<Record<UserRole, Readonly<RoleGovernanceCapabilities>>> = {
  admin: {
    canDecideApprovals: true,
    canExportApprovals: true,
    canViewGovernanceAudit: true,
    canManageGlobalRules: true,
    canManageJudgeConfig: true,
    canViewLLMProfiles: true,
  },
  reviewer: {
    canDecideApprovals: true,
    canExportApprovals: true,
    canViewGovernanceAudit: true,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: false,
  },
  operator: {
    canDecideApprovals: false,
    canExportApprovals: false,
    canViewGovernanceAudit: false,
    canManageGlobalRules: false,
    canManageJudgeConfig: false,
    canViewLLMProfiles: true,
  },
};

export const EMPTY_GOVERNANCE_CAPABILITIES: Readonly<GovernanceCapabilities> = Object.freeze({
  loaded: false,
  canDecideApprovals: false,
  canExportApprovals: false,
  canViewGovernanceAudit: false,
  canManageGlobalRules: false,
  canManageJudgeConfig: false,
  canViewLLMProfiles: false,
});

function isVerifiedRole(role: unknown): role is UserRole {
  return role === "admin" || role === "reviewer" || role === "operator";
}

function isCapabilityMap(value: unknown): value is CapabilityMap {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasManifestGrant(capabilities: CapabilityMap, key: string): boolean {
  return Object.hasOwn(capabilities, key) && capabilities[key] === true;
}

/**
 * Resolves governance UI capabilities for the current user.
 *
 * Fails closed whenever the user profile is absent, still loading, has an empty
 * `id` (e.g. `EMPTY_USER` before `/api/auth/me` resolves), carries an
 * unrecognized/unverified role (including `toCurrentUser` fallback with
 * `roleVerified === false`), or lacks a server capability manifest. Any grant
 * omitted from `user.capabilities` stays disabled, matching `hasCapability`.
 */
export function getGovernanceCapabilities(user: GovernanceCapabilityUser | null | undefined): GovernanceCapabilities {
  if (!user || user.loading === true) {
    return EMPTY_GOVERNANCE_CAPABILITIES;
  }
  const id = typeof user.id === "string" ? user.id.trim() : "";
  if (!id || user.roleVerified === false || !isVerifiedRole(user.role)) {
    return EMPTY_GOVERNANCE_CAPABILITIES;
  }
  if (!isCapabilityMap(user.capabilities)) {
    return EMPTY_GOVERNANCE_CAPABILITIES;
  }

  const base = GOVERNANCE_ROLE_CAPABILITY_MATRIX[user.role];
  const manifest = user.capabilities;

  const canDecideApprovals = base.canDecideApprovals && hasManifestGrant(manifest, "governance.approvals.decide");
  const canViewGovernanceAudit = base.canViewGovernanceAudit && hasManifestGrant(manifest, "governance.audit.read");
  const canExportApprovals = base.canExportApprovals && canDecideApprovals && canViewGovernanceAudit;
  const canManageGlobalRules = base.canManageGlobalRules && hasManifestGrant(manifest, "governance.rules.write");
  const canManageJudgeConfig = base.canManageJudgeConfig && hasManifestGrant(manifest, "governance.rules.write");
  const canViewLLMProfiles = base.canViewLLMProfiles && hasManifestGrant(manifest, "tasks.write");

  return {
    loaded: true,
    canDecideApprovals,
    canExportApprovals,
    canViewGovernanceAudit,
    canManageGlobalRules,
    canManageJudgeConfig,
    canViewLLMProfiles,
  };
}
