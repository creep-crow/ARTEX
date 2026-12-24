import type { Capability, CurrentUser } from "./auth";
import type { TrafficDeleteMode } from "./traffic-error-state";

export type CapabilitySubject = Pick<CurrentUser, "id" | "role" | "roleVerified" | "capabilities"> | null | undefined;

function canWhenReady(user: CapabilitySubject, loading: boolean, capability: Capability): boolean {
  if (
    loading ||
    !user ||
    typeof user.id !== "string" ||
    !user.id.trim() ||
    user.roleVerified === false ||
    !user.capabilities ||
    typeof user.capabilities !== "object" ||
    Array.isArray(user.capabilities)
  ) {
    return false;
  }
  return Object.hasOwn(user.capabilities, capability) && user.capabilities[capability] === true;
}

export interface TrafficPermissions {
  canManageRewriteRules: boolean;
  canWriteSettings: boolean;
  canDeleteTraffic: boolean;
  canDeleteAllTraffic: boolean;
  canWritePresets: boolean;
  canUseRepeater: boolean;
  showPermissionNotice: boolean;
}

export function resolveTrafficPermissions(user: CapabilitySubject, loading: boolean): TrafficPermissions {
  const canManageRewriteRules = canWhenReady(user, loading, "traffic.rewrite_rules.write");
  const canWriteSettings = canWhenReady(user, loading, "settings.write");
  const canDeleteTraffic = canWhenReady(user, loading, "traffic.delete");
  const canDeleteAllTraffic = canWhenReady(user, loading, "traffic.delete_all");
  const canWritePresets = canWhenReady(user, loading, "traffic.presets.write");
  const canUseRepeater = canWhenReady(user, loading, "traffic.repeater.write");
  return {
    canManageRewriteRules,
    canWriteSettings,
    canDeleteTraffic,
    canDeleteAllTraffic,
    canWritePresets,
    canUseRepeater,
    showPermissionNotice: !loading && (!canDeleteTraffic || !canDeleteAllTraffic),
  };
}

export function canExecuteTrafficDelete(
  mode: TrafficDeleteMode,
  perms: Pick<TrafficPermissions, "canDeleteTraffic" | "canDeleteAllTraffic">,
): boolean {
  return mode === "all" ? perms.canDeleteAllTraffic : perms.canDeleteTraffic;
}

export interface TasksPermissions {
  canWriteTasks: boolean;
  canWriteTaskRewriteRules: boolean;
  canWriteSettings: boolean;
  isReadOnly: boolean;
  isRewriteRulesReadOnly: boolean;
}

export function resolveTasksPermissions(user: CapabilitySubject, loading: boolean): TasksPermissions {
  const canWriteTasks = canWhenReady(user, loading, "tasks.write");
  const canWriteTaskRewriteRules = canWhenReady(user, loading, "tasks.rewrite_rules.write");
  const canWriteSettings = canWhenReady(user, loading, "settings.write");
  return {
    canWriteTasks,
    canWriteTaskRewriteRules,
    canWriteSettings,
    isReadOnly: !loading && !canWriteTasks,
    isRewriteRulesReadOnly: !loading && !canWriteTaskRewriteRules,
  };
}

export interface AssetsPermissions {
  canWriteAssets: boolean;
  isReadOnly: boolean;
}

export function resolveAssetsPermissions(user: CapabilitySubject, loading: boolean): AssetsPermissions {
  const canWriteAssets = canWhenReady(user, loading, "assets.write");
  return {
    canWriteAssets,
    isReadOnly: !loading && !canWriteAssets,
  };
}

export interface FindingsPermissions {
  canWriteFindings: boolean;
  isReadOnly: boolean;
  showReadOnlyNotice: boolean;
}

export function resolveFindingsPermissions(user: CapabilitySubject, loading: boolean): FindingsPermissions {
  const canWriteFindings = canWhenReady(user, loading, "findings.write");
  return {
    canWriteFindings,
    isReadOnly: !canWriteFindings,
    showReadOnlyNotice: !loading && !canWriteFindings,
  };
}

export function canEditFindingRecord(
  finding: { inherited?: boolean } | null | undefined,
  canWriteFindings: boolean,
): boolean {
  return Boolean(finding && !finding.inherited && canWriteFindings);
}
