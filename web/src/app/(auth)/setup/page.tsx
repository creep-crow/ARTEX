"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [needsMigration, setNeedsMigration] = useState(false);
  // 查不到初始化状态时不能默认当成"未初始化"——那样会把初始化表单摆给一个
  // 其实已经设过密码的实例。此时关闭入口。
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized, needs_migration }) => {
        if (initialized) {
          router.replace("/login");
          return;
        }
        setNeedsMigration(Boolean(needs_migration));
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmedUser = username.trim();
    const trimmedEmail = email.trim();
    if (!trimmedUser || !trimmedEmail) {
      setError("请填写管理员用户名和邮箱");
      return;
    }
    if (trimmedUser.toLowerCase() === "artex") {
      setError("不能使用已废弃的共享用户名 ARTEX，请设置个人管理员用户名");
      return;
    }

    if (needsMigration) {
      if (!currentPassword) {
        setError("请输入旧版管理员密码以验证身份");
        return;
      }
      if (password && password !== confirm) {
        setError("两次输入的新密码不一致");
        return;
      }
      if (password && password.length < 8) {
        setError("新密码长度至少 8 位");
        return;
      }
      setLoading(true);
      setError("");
      try {
        const { user } = await api.migrateAdmin({
          username: trimmedUser,
          email: trimmedEmail,
          display_name: displayName.trim() || undefined,
          current_password: currentPassword,
          new_password: password || undefined,
        });
        if (user) auth.setCachedUser(user);
        window.location.replace("/function/tasks");
      } catch (err) {
        setError(err instanceof Error ? err.message : "迁移失败");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { user } = await api.initAdmin({
        username: trimmedUser,
        email: trimmedEmail,
        display_name: displayName.trim() || undefined,
        password,
      });
      if (user) auth.setCachedUser(user);
      let nextPath = "/function/tasks";
      try {
        const stats = await api.stats();
        if (!stats.llm_configured) {
          nextPath = "/system/llm?onboarding=1";
        }
      } catch {
        // Fall back cleanly to /function/tasks if the readiness check fails.
      }
      window.location.replace(nextPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <div role="status" className="flex min-h-dvh items-center justify-center text-muted-foreground">
        正在检查初始化状态…
      </div>
    );
  }

  const canSubmit = needsMigration
    ? Boolean(username.trim() && email.trim() && currentPassword && (!password || password === confirm))
    : Boolean(username.trim() && email.trim() && password && confirm);

  let heading = "创建初始管理员账户";
  let subtitle =
    "首次使用 ARTEX，请创建首个管理员（admin）账户。之后可在「用户管理」中为团队成员分配 reviewer、operator 或 admin 角色。";
  if (unavailable) {
    heading = "无法确认初始化状态";
    subtitle = "后端或数据库暂时不可用。为避免覆盖实例上已有的凭证，初始化入口已临时关闭——请恢复服务后重试。";
  } else if (needsMigration) {
    heading = "迁移为多用户管理员账户";
    subtitle =
      "检测到旧版共享密码。请验证原密码并创建您的个人管理员账户（默认保留原有密码，完成后将停用共享 ARTEX 登录）。";
  }

  let submitLabel = needsMigration ? "完成迁移并登录" : "创建管理员并登录";
  if (loading) {
    submitLabel = needsMigration ? "迁移中..." : "创建中...";
  }

  return (
    <div className="flex h-dvh">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center bg-primary p-12 text-center lg:flex lg:w-1/3">
        <div className="relative flex items-center justify-center">
          <div className="absolute size-80 rounded-full border border-primary-foreground/10" />
          <div className="absolute size-60 rounded-full border border-primary-foreground/15" />
          <div className="absolute size-40 rounded-full border border-primary-foreground/20" />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo.png" alt="ARTEX" width={160} height={160} className="relative brightness-0 invert" />
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-2/3">
        <div className="w-full max-w-md space-y-8 py-12 lg:py-20">
          <div className="space-y-3 text-center">
            <h2 className="font-medium text-2xl tracking-tight">{heading}</h2>
            <p className="mx-auto max-w-xl text-muted-foreground text-sm">{subtitle}</p>
          </div>
          {unavailable ? (
            <div className="flex flex-col gap-4">
              {error && (
                <p role="alert" className="text-center text-destructive text-sm">
                  {error}
                </p>
              )}
              <Button type="button" className="w-full" onClick={() => window.location.reload()}>
                重试
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-4">
              <div className="space-y-1.5">
                <Label htmlFor="username">管理员用户名</Label>
                <Input
                  id="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="例如：alice.admin"
                  autoFocus
                  autoComplete="username"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="email">邮箱地址</Label>
                <Input
                  id="email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="例如：admin@company.com"
                  autoComplete="email"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="displayName">显示名称（可选）</Label>
                <Input
                  id="displayName"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="例如：安全团队管理员"
                />
              </div>

              {needsMigration && (
                <div className="space-y-1.5">
                  <Label htmlFor="currentPassword">旧版共享密码</Label>
                  <Input
                    id="currentPassword"
                    type="password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    placeholder="输入原 ARTEX 登录密码"
                    autoComplete="current-password"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <Label htmlFor="password">{needsMigration ? "新密码（留空则保留原密码）" : "密码"}</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="至少 8 位"
                  autoComplete="new-password"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm">{needsMigration ? "确认新密码（可选）" : "确认密码"}</Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="再次输入密码"
                  autoComplete="new-password"
                />
              </div>
              {error && (
                <p role="alert" className="text-destructive text-sm">
                  {error}
                </p>
              )}
              <Button type="submit" className="w-full" disabled={loading || !canSubmit}>
                {submitLabel}
              </Button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
