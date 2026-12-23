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

export type GovernanceCapabilityUser = Partial<Pick<CurrentUser, "id" | "role" | "capabilities">> & {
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

function allowWithManifest(roleAllowed: boolean, capabilities: CapabilityMap | undefined, key: string): boolean {
  if (!roleAllowed) return false;
  if (capabilities && typeof capabilities[key] === "boolean") {
    return capabilities[key];
  }
  return true;
}

/**
 * Resolves governance UI capabilities for the current user.
 *
 * Fails closed whenever the user profile is absent, still loading, has an empty
 * `id` (e.g. `EMPTY_USER` before `/api/auth/me` resolves), or carries an
 * unrecognized role.
 */
export function getGovernanceCapabilities(user: GovernanceCapabilityUser | null | undefined): GovernanceCapabilities {
  if (!user || user.loading === true) {
    return EMPTY_GOVERNANCE_CAPABILITIES;
  }
  const id = typeof user.id === "string" ? user.id.trim() : "";
  if (!id || !isVerifiedRole(user.role)) {
    return EMPTY_GOVERNANCE_CAPABILITIES;
  }

  const base = GOVERNANCE_ROLE_CAPABILITY_MATRIX[user.role];
  const manifest = user.capabilities;

  return {
    loaded: true,
    canDecideApprovals: allowWithManifest(base.canDecideApprovals, manifest, "governance.approvals.decide"),
    canExportApprovals: base.canExportApprovals,
    canViewGovernanceAudit: allowWithManifest(base.canViewGovernanceAudit, manifest, "governance.audit.read"),
    canManageGlobalRules: allowWithManifest(base.canManageGlobalRules, manifest, "governance.rules.write"),
    canManageJudgeConfig: base.canManageJudgeConfig,
    canViewLLMProfiles: base.canViewLLMProfiles,
  };
}
