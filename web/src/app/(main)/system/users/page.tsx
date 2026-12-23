"use client";

import * as React from "react";

import { KeyRound, Plus, RefreshCw, Shield, Trash2, UserCheck, UserX } from "lucide-react";
import { toast } from "sonner";

import { useConfirm } from "@/components/confirm-dialog-provider";
import { QueryErrorState, StaleDataBanner } from "@/components/query-state";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { isApiError } from "@/lib/api-error";
import type { UserAccount, UserRole } from "@/lib/types";

const ROLE_OPTIONS: { value: UserRole; label: string; desc: string }[] = [
  { value: "reviewer", label: "审阅者 (reviewer)", desc: "只读查看发现与审计日志，并可审批/拒绝待审请求" },
  { value: "operator", label: "运维 (operator)", desc: "管理任务与发现研判，不能修改系统配置或删除全局策略" },
  { value: "admin", label: "管理员 (admin)", desc: "完整管理用户、角色、全局策略、系统配置与审计日志" },
];

const ROLE_BADGE_VARIANT: Record<UserRole, "default" | "secondary" | "outline"> = {
  admin: "default",
  operator: "secondary",
  reviewer: "outline",
};

function getRoleLabel(role: UserRole): string {
  return ROLE_OPTIONS.find((opt) => opt.value === role)?.label ?? role;
}

export default function UsersManagementPage() {
  const confirm = useConfirm();
  const currentUser = useCurrentUser();

  const [users, setUsers] = React.useState<UserAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<unknown>(null);
  const [forbidden, setForbidden] = React.useState(false);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [busyId, setBusyId] = React.useState<string | null>(null);

  const [username, setUsername] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [displayName, setDisplayName] = React.useState("");
  const [role, setRole] = React.useState<UserRole>("reviewer");
  const [password, setPassword] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const isSelfUser = React.useCallback(
    (user: UserAccount) => Boolean(currentUser.id && user.id === currentUser.id),
    [currentUser.id],
  );

  const loadUsers = React.useCallback(async () => {
    setLoading(true);
    setForbidden(false);
    try {
      const list = await api.listUsers();
      setUsers(list);
      setLoadError(null);
    } catch (err) {
      if (isApiError(err) && err.status === 403) {
        setForbidden(true);
        setLoadError(null);
      } else {
        setLoadError(err);
        toast.error(`加载用户列表失败：${err instanceof Error ? err.message : "未知错误"}`);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim() || !email.trim() || !password) {
      toast.error("请完整填写用户名、邮箱和密码");
      return;
    }
    setCreating(true);
    try {
      await api.createUser({
        username: username.trim(),
        email: email.trim(),
        display_name: displayName.trim() || undefined,
        role,
        password,
      });
      toast.success(`已创建用户 ${username.trim()}`);
      setCreateOpen(false);
      setUsername("");
      setEmail("");
      setDisplayName("");
      setRole("reviewer");
      setPassword("");
      await loadUsers();
    } catch (err) {
      toast.error(`创建失败：${err instanceof Error ? err.message : "未知错误"}`);
    } finally {
      setCreating(false);
    }
  }

  async function handleRoleChange(user: UserAccount, nextRole: UserRole) {
    if (nextRole === user.role || isSelfUser(user)) return;
    const currentLabel = getRoleLabel(user.role);
    const nextLabel = getRoleLabel(nextRole);
    await confirm({
      title: `确认变更 ${user.username} 的角色？`,
      description: `将角色从「${currentLabel}」调整为「${nextLabel}」。`,
      impacts: ["立即吊销该用户的所有活跃登录会话，需重新登录后生效", "保留历史审批与治理审计归因记录"],
      confirmLabel: "确认变更",
      variant: "default",
      onConfirm: async () => {
        setBusyId(user.id);
        try {
          await api.updateUser(user.id, { role: nextRole });
          toast.success(`已将 ${user.username} 的角色调整为 ${nextLabel}，并使其旧会话失效`);
          await loadUsers();
        } catch (err) {
          toast.error(`角色修改失败：${err instanceof Error ? err.message : "未知错误"}`);
        } finally {
          setBusyId(null);
        }
      },
    });
  }

  async function handleToggleActive(user: UserAccount) {
    if (user.is_active) {
      if (isSelfUser(user)) return;
      await confirm({
        title: `确认停用用户 ${user.username}？`,
        description: "停用后该用户将无法登录系统，直到管理员重新启用。",
        impacts: ["立即吊销该用户的所有活跃登录会话", "保留历史审批与治理审计归因记录"],
        confirmLabel: "确认停用",
        variant: "destructive",
        onConfirm: async () => {
          setBusyId(user.id);
          try {
            await api.updateUser(user.id, { is_active: false });
            toast.success(`已停用 ${user.username} 并立即吊销其会话`);
            await loadUsers();
          } catch (err) {
            toast.error(`操作失败：${err instanceof Error ? err.message : "未知错误"}`);
          } finally {
            setBusyId(null);
          }
        },
      });
      return;
    }

    setBusyId(user.id);
    try {
      await api.updateUser(user.id, { is_active: true });
      toast.success(`已重新启用 ${user.username}`);
      await loadUsers();
    } catch (err) {
      toast.error(`操作失败：${err instanceof Error ? err.message : "未知错误"}`);
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevokeSessions(user: UserAccount) {
    await confirm({
      title: `确认吊销 ${user.username} 的所有会话？`,
      description: "该用户当前在所有设备上的登录状态将立即失效，需要重新登录。",
      impacts: ["立即强制注销该用户的所有活跃登录会话", "不影响账户状态、角色权限及历史审计记录"],
      confirmLabel: "确认吊销",
      variant: "default",
      onConfirm: async () => {
        setBusyId(user.id);
        try {
          await api.revokeUserSessions(user.id);
          toast.success(`已强制注销 ${user.username} 的所有活动会话`);
        } catch (err) {
          toast.error(`吊销会话失败：${err instanceof Error ? err.message : "未知错误"}`);
        } finally {
          setBusyId(null);
        }
      },
    });
  }

  async function handleDeleteUser(user: UserAccount) {
    if (isSelfUser(user)) return;
    await confirm({
      title: `确认删除用户 ${user.username}？`,
      description: "此操作不可撤销，请确认是否永久删除该账户。",
      impacts: ["立即吊销该用户的所有活跃登录会话", "保留历史审批与治理审计归因记录"],
      confirmLabel: "确认删除",
      variant: "destructive",
      onConfirm: async () => {
        setBusyId(user.id);
        try {
          await api.deleteUser(user.id);
          toast.success(`已删除用户 ${user.username}`);
          await loadUsers();
        } catch (err) {
          toast.error(`删除失败：${err instanceof Error ? err.message : "未知错误"}`);
        } finally {
          setBusyId(null);
        }
      },
    });
  }

  if (forbidden) {
    return (
      <div className="mx-auto max-w-3xl p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="size-5 text-destructive" />
              无权访问用户管理
            </CardTitle>
            <CardDescription>仅管理员（admin）可以查看和管理团队成员账户、角色与活动会话。</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  const hasInitialError = Boolean(loadError) && users.length === 0;
  const hasRefreshError = Boolean(loadError) && users.length > 0;

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">用户与角色管理</h1>
          <p className="text-sm text-muted-foreground">管理团队成员账户、角色权限与活动会话。</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadUsers()} disabled={loading}>
            <RefreshCw className="mr-1.5 size-4" />
            刷新
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-1.5 size-4" />
            新增用户
          </Button>
        </div>
      </div>

      {hasRefreshError && (
        <StaleDataBanner
          title="用户列表刷新失败"
          error={loadError}
          onRetry={() => void loadUsers()}
          retrying={loading}
        />
      )}

      {hasInitialError ? (
        <QueryErrorState
          title="用户列表加载失败"
          error={loadError}
          onRetry={() => void loadUsers()}
          retrying={loading}
        />
      ) : (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">账户列表</CardTitle>
            <CardDescription>
              停用账户或变更角色会立即吊销该用户的所有活跃令牌，同时保留历史审批与操作归因记录。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户</TableHead>
                  <TableHead>邮箱</TableHead>
                  <TableHead>角色</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>最近登录</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && users.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                      正在加载用户列表…
                    </TableCell>
                  </TableRow>
                ) : users.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                      暂无用户记录
                    </TableCell>
                  </TableRow>
                ) : (
                  users.map((u) => {
                    const isBusy = busyId === u.id;
                    const isSelf = isSelfUser(u);
                    const disableRoleChange = isBusy || isSelf;
                    const disableToggleActive = isBusy || (isSelf && u.is_active);
                    const disableDelete = isBusy || isSelf;
                    let toggleActiveTitle = "重新启用账户";
                    if (isSelf && u.is_active) {
                      toggleActiveTitle = "不能停用当前登录账户";
                    } else if (u.is_active) {
                      toggleActiveTitle = "停用账户并吊销会话";
                    }
                    return (
                      <TableRow key={u.id}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="font-medium">{u.display_name || u.username}</span>
                            {isSelf && (
                              <Badge variant="outline" className="text-xs">
                                当前账户
                              </Badge>
                            )}
                          </div>
                          <div className="text-xs text-muted-foreground">{u.username}</div>
                        </TableCell>
                        <TableCell className="text-sm">{u.email}</TableCell>
                        <TableCell>
                          <span className="inline-flex" title={isSelf ? "不能修改当前登录账户的角色" : undefined}>
                            <Select
                              value={u.role}
                              disabled={disableRoleChange}
                              onValueChange={(val) => void handleRoleChange(u, val as UserRole)}
                            >
                              <SelectTrigger
                                aria-label={`用户角色：${u.display_name || u.username}`}
                                className="h-8 w-40"
                              >
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {ROLE_OPTIONS.map((opt) => (
                                  <SelectItem key={opt.value} value={opt.value}>
                                    {opt.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </span>
                        </TableCell>
                        <TableCell>
                          <Badge variant={u.is_active ? ROLE_BADGE_VARIANT[u.role] : "destructive"}>
                            {u.is_active ? "已启用" : "已停用"}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "从未登录"}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1">
                            <span className="inline-flex" title={toggleActiveTitle}>
                              <Button
                                variant="outline"
                                size="sm"
                                className="px-2.5"
                                disabled={disableToggleActive}
                                onClick={() => void handleToggleActive(u)}
                              >
                                {u.is_active ? <UserX className="size-3.5" /> : <UserCheck className="size-3.5" />}
                                <span className="ml-1">{u.is_active ? "停用" : "启用"}</span>
                              </Button>
                            </span>
                            <Button
                              variant="outline"
                              size="sm"
                              className="px-2.5"
                              disabled={isBusy}
                              onClick={() => void handleRevokeSessions(u)}
                              title="吊销该用户的所有活跃会话"
                            >
                              <KeyRound className="size-3.5" />
                              <span className="ml-1">吊销会话</span>
                            </Button>
                            <span className="inline-flex" title={isSelf ? "不能删除当前登录账户" : "删除用户"}>
                              <Button
                                variant="ghost"
                                size="icon"
                                disabled={disableDelete}
                                onClick={() => void handleDeleteUser(u)}
                                aria-label={`删除 ${u.username}`}
                                className="text-destructive hover:text-destructive"
                              >
                                <Trash2 className="size-4" />
                              </Button>
                            </span>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={handleCreateUser}>
            <DialogHeader>
              <DialogTitle>新增团队成员</DialogTitle>
              <DialogDescription>为成员创建个人登录账户并分配最小权限角色。</DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-3 py-4">
              <div className="space-y-1.5">
                <Label htmlFor="new-username">用户名</Label>
                <Input
                  id="new-username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="例如：reviewer.alice"
                  disabled={creating}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="new-email">邮箱</Label>
                <Input
                  id="new-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="例如：reviewer.alice@company.com"
                  disabled={creating}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="new-display-name">显示名称（可选）</Label>
                <Input
                  id="new-display-name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="例如：Alice"
                  disabled={creating}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="new-role">角色</Label>
                <Select value={role} onValueChange={(v) => setRole(v as UserRole)} disabled={creating}>
                  <SelectTrigger id="new-role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ROLE_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">{ROLE_OPTIONS.find((o) => o.value === role)?.desc}</p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="new-password">初始密码（至少 8 位）</Label>
                <Input
                  id="new-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="至少 8 位"
                  disabled={creating}
                />
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)} disabled={creating}>
                取消
              </Button>
              <Button type="submit" disabled={creating}>
                {creating ? "创建中…" : "确认创建"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
