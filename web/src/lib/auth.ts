import type { UserAccount, UserRole } from "@/lib/types";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: UserRole;
}

const MOCK_USER: CurrentUser = {
  id: "usr-mock-admin",
  name: "Admin",
  username: "admin",
  email: "admin@example.invalid",
  avatar: "",
  role: "admin",
};

function isValidRole(value: unknown): value is UserRole {
  return value === "reviewer" || value === "operator" || value === "admin";
}

export function toCurrentUser(user: UserAccount | CurrentUser): CurrentUser {
  const displayName = "display_name" in user ? user.display_name : user.name;
  return {
    id: user.id,
    name: displayName || user.username,
    username: user.username,
    email: user.email ?? "",
    avatar: "avatar" in user ? (user.avatar ?? "") : "",
    role: isValidRole(user.role) ? user.role : "reviewer",
  };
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
    if (!force && cachedUser) return cachedUser;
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
        };
        if (data.authenticated === false || !data.user) {
          cachedUser = null;
          return null;
        }
        const normalized = toCurrentUser(data.user);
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
