import type { UserAccount, UserRole } from "@/lib/types";

export type Capability =
  | "settings.write"
  | "updates.read"
  | "updates.write"
  | "users.manage"
  | "traffic.rewrite_rules.write"
  | "governance.audit.read"
  | "governance.approvals.decide"
  | "governance.rules.write"
  | "tasks.write"
  | "tasks.rewrite_rules.write"
  | "assets.write"
  | "findings.write"
  | "traffic.presets.write"
  | "traffic.repeater.write"
  | "traffic.delete"
  | "traffic.delete_all";

export type CapabilityMap = Record<string, boolean>;

export const ALL_CAPABILITIES: readonly Capability[] = [
  "settings.write",
  "updates.read",
  "updates.write",
  "users.manage",
  "traffic.rewrite_rules.write",
  "governance.audit.read",
  "governance.approvals.decide",
  "governance.rules.write",
  "tasks.write",
  "tasks.rewrite_rules.write",
  "assets.write",
  "findings.write",
  "traffic.presets.write",
  "traffic.repeater.write",
  "traffic.delete",
  "traffic.delete_all",
] as const;

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: UserRole;
  roleVerified?: boolean;
  capabilities?: CapabilityMap;
}

const MOCK_CAPABILITIES: CapabilityMap = Object.fromEntries(ALL_CAPABILITIES.map((cap) => [cap, true]));

const MOCK_USER: CurrentUser = {
  id: "usr-mock-admin",
  name: "Admin",
  username: "admin",
  email: "admin@example.invalid",
  avatar: "",
  role: "admin",
  capabilities: MOCK_CAPABILITIES,
};

const ROLE_DISPLAY_LABELS: Record<UserRole, string> = {
  admin: "管理员 (admin)",
  operator: "运维 (operator)",
  reviewer: "审阅者 (reviewer)",
};

export function formatRoleLabel(role?: UserRole | string): string {
  if (!role) return "当前用户";
  return ROLE_DISPLAY_LABELS[role as UserRole] ?? role;
}

function isValidRole(value: unknown): value is UserRole {
  return value === "reviewer" || value === "operator" || value === "admin";
}

export function normalizeCapabilities(raw: unknown): CapabilityMap | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out: CapabilityMap = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof value === "boolean") {
      out[key] = value;
    }
  }
  return out;
}

export function hasCapability(
  user: Pick<CurrentUser, "id" | "capabilities" | "roleVerified"> | null | undefined,
  capability: Capability | string,
): boolean {
  if (!user?.id?.trim() || user.roleVerified === false || !user.capabilities) return false;
  return Object.hasOwn(user.capabilities, capability) && user.capabilities[capability] === true;
}

export function toCurrentUser(user: UserAccount | CurrentUser, capabilities?: CapabilityMap): CurrentUser {
  const displayName = "display_name" in user ? user.display_name : user.name;
  let resolvedCapabilities: CapabilityMap | undefined;
  if (capabilities !== undefined) {
    resolvedCapabilities = normalizeCapabilities(capabilities);
  } else if ("capabilities" in user) {
    resolvedCapabilities = normalizeCapabilities(user.capabilities);
  }
  const roleVerified = isValidRole(user.role) && !("roleVerified" in user && user.roleVerified === false);
  const normalized: CurrentUser = {
    id: user.id,
    name: displayName || user.username,
    username: user.username,
    email: user.email ?? "",
    avatar: "avatar" in user ? (user.avatar ?? "") : "",
    role: roleVerified ? user.role : "reviewer",
  };
  if (!roleVerified) {
    normalized.roleVerified = false;
  }
  if (resolvedCapabilities !== undefined) {
    normalized.capabilities = resolvedCapabilities;
  }
  return normalized;
}

const LEGACY_TOKEN_KEY = "artex_token";

// 升级隐私清理：移除旧版写入 localStorage 的遗留 artex_token 键。
// 仅执行单键删除，不读回、不重新保存令牌，也不影响其他站点偏好；
// 在 SSR 或浏览器禁用/限制 localStorage 时静默忽略。
export function clearLegacyStoredToken(): void {
  try {
    if (typeof window === "undefined") return;
    window.localStorage?.removeItem(LEGACY_TOKEN_KEY);
  } catch {
    // Ignore SecurityError / disabled storage environments.
  }
}

// 升级后首次在浏览器加载认证模块时立即清理旧版遗留键。
clearLegacyStoredToken();

// In-memory UI display cache only; session credentials live exclusively in the
// server-managed HttpOnly cookie and are never stored in browser-readable storage.
let cachedUser: CurrentUser | null = null;
let inflightMe: Promise<CurrentUser | null> | null = null;

export const auth = {
  clearLegacyStoredToken,

  getCachedUser(): CurrentUser | null {
    if (process.env.NEXT_PUBLIC_MOCK === "1") return MOCK_USER;
    return cachedUser;
  },

  // 仅用于内存中的 UI 展示缓存；权限校验始终由后端服务端强制执行。
  setCachedUser(user: UserAccount | CurrentUser | null): void {
    cachedUser = user ? toCurrentUser(user) : null;
  },

  clearCachedUser(): void {
    cachedUser = null;
    inflightMe = null;
  },

  async fetchCurrentUser(force = false): Promise<CurrentUser | null> {
    clearLegacyStoredToken();
    if (process.env.NEXT_PUBLIC_MOCK === "1") return MOCK_USER;
    if (!force && cachedUser && cachedUser.capabilities !== undefined) return cachedUser;
    if (!force && inflightMe !== null) return inflightMe;

    inflightMe = fetch("/api/auth/me", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    })
      .then(async (res) => {
        if (!res.ok) {
          cachedUser = null;
          return null;
        }
        const data = (await res.json()) as {
          authenticated?: boolean;
          user?: UserAccount | CurrentUser;
          capabilities?: unknown;
        };
        if (data.authenticated === false || !data.user) {
          cachedUser = null;
          return null;
        }
        const capabilities = normalizeCapabilities(data.capabilities) ?? {};
        const normalized = toCurrentUser(data.user, capabilities);
        cachedUser = normalized;
        return normalized;
      })
      .catch(() => {
        cachedUser = null;
        return null;
      })
      .finally(() => {
        inflightMe = null;
      });

    return inflightMe;
  },

  async logout(): Promise<void> {
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      cachedUser = null;
      inflightMe = null;
      clearLegacyStoredToken();
      return;
    }
    let res: Response;
    try {
      res = await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
      });
    } catch (err) {
      throw new Error("无法连接到服务，退出登录未确认，请检查网络后重试", { cause: err });
    }
    if (!res.ok) {
      let message = res.status >= 500 ? "服务暂时不可用，退出登录未确认，请稍后重试" : "退出登录未确认，请稍后重试";
      try {
        const data = (await res.json()) as { error?: unknown };
        if (typeof data?.error === "string" && data.error.trim()) {
          message = data.error.trim();
        }
      } catch {
        // Ignore non-JSON error bodies and keep the fallback message.
      }
      throw new Error(message);
    }
    cachedUser = null;
    inflightMe = null;
    clearLegacyStoredToken();
  },
};
