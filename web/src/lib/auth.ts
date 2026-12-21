import type { UserAccount, UserRole } from "@/lib/types";

const TOKEN_KEY = "artex_token";
const USER_CACHE_KEY = "artex_user";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: UserRole;
}

function isValidRole(value: unknown): value is UserRole {
  return value === "reviewer" || value === "operator" || value === "admin";
}

export function toCurrentUser(user: UserAccount): CurrentUser {
  return {
    id: user.id,
    name: user.display_name || user.username,
    username: user.username,
    email: user.email,
    avatar: "",
    role: isValidRole(user.role) ? user.role : "reviewer",
  };
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo：无真实登录，返回一个假 token 让路由守卫放行、直接进主界面。
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // 同步写 cookie，供 Next.js middleware 服务端读取
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  // 仅用于 UI 展示缓存；权限校验始终由后端服务端强制执行。
  setCachedUser(user: UserAccount): void {
    if (typeof window === "undefined") return;
    localStorage.setItem(USER_CACHE_KEY, JSON.stringify(toCurrentUser(user)));
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_CACHE_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  // 返回最近一次由后端 /api/auth/me 或登录接口下发的展示元数据，
  // 若本地尚无缓存则仅从 JWT payload 读取非权威展示字段（绝不用于安全判断）。
  getCurrentUser(): CurrentUser | null {
    if (typeof window === "undefined") return null;
    const token = this.getToken();
    if (!token) return null;
    try {
      const cached = localStorage.getItem(USER_CACHE_KEY);
      if (cached) {
        const parsed = JSON.parse(cached) as Partial<CurrentUser>;
        if (parsed.id && parsed.username && isValidRole(parsed.role)) {
          return {
            id: parsed.id,
            name: parsed.name || parsed.username,
            username: parsed.username,
            email: parsed.email ?? "",
            avatar: parsed.avatar ?? "",
            role: parsed.role,
          };
        }
      }
    } catch {
      // ignore corrupted cache
    }
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      if (!payload.sub || !payload.username || !isValidRole(payload.role)) return null;
      return {
        id: String(payload.sub),
        name: String(payload.username),
        username: String(payload.username),
        email: typeof payload.email === "string" ? payload.email : "",
        avatar: "",
        role: payload.role,
      };
    } catch {
      return null;
    }
  },
};
