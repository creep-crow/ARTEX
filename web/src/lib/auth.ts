export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

const MOCK_USER: CurrentUser = {
  id: "1",
  name: "ARTEX",
  username: "ARTEX",
  email: "",
  avatar: "",
  role: "operator",
};

const LEGACY_TOKEN_STORAGE_KEY = "artex_token";

let cachedUser: CurrentUser | null = null;
let inflightMe: Promise<CurrentUser | null> | null = null;

function clearLegacyTokenStorage(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage?.removeItem(LEGACY_TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage errors when browser privacy settings disable localStorage.
  }
}

clearLegacyTokenStorage();

export const auth = {
  clearLegacyTokenStorage,

  getCachedUser(): CurrentUser | null {
    if (process.env.NEXT_PUBLIC_MOCK === "1") return MOCK_USER;
    return cachedUser;
  },

  setCachedUser(user: CurrentUser | null): void {
    cachedUser = user;
  },

  clearCachedUser(): void {
    cachedUser = null;
    inflightMe = null;
    clearLegacyTokenStorage();
  },

  async fetchCurrentUser(force = false): Promise<CurrentUser | null> {
    clearLegacyTokenStorage();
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
        const data = (await res.json()) as { authenticated?: boolean; user?: CurrentUser };
        if (!data.authenticated || !data.user) {
          cachedUser = null;
          return null;
        }
        cachedUser = data.user;
        return data.user;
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
      clearLegacyTokenStorage();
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
    clearLegacyTokenStorage();
  },
};
