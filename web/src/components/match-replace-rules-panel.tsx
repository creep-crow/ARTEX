"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ArrowDownIcon,
  ArrowUpIcon,
  EyeIcon,
  EyeOffIcon,
  Loader2Icon,
  PencilIcon,
  RadioTowerIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { PermissionNotice } from "@/components/permissions/permission-guard";
import { QueryErrorState, StaleDataBanner } from "@/components/query-state";
import { RewriteRuleDrawer } from "@/components/rewrite-rule-drawer";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { formatApiError } from "@/lib/api-error";
import { formatRoleLabel } from "@/lib/auth";
import {
  formatRewriteMatchSummary,
  isSensitiveRewriteRule,
  REWRITE_ACTION_LABEL,
  REWRITE_SECTION_LABEL,
  rewriteActionBadgeClass,
} from "@/lib/rewrite-rules";
import type { ProxyRewriteRule, ProxyRewriteRuleInput, ProxyRewriteRuleUpdateInput } from "@/lib/types";
import { cn } from "@/lib/utils";

interface MatchReplaceRulesPanelProps {
  rules: ProxyRewriteRule[];
  loading: boolean;
  error?: unknown;
  refreshError?: unknown;
  canManage?: boolean;
  canEnableCapture?: boolean;
  roleLabel?: string;
  trafficCaptureEnabled: boolean;
  enablingCapture: boolean;
  onEnableCapture: () => void;
  drawerOpen: boolean;
  onDrawerOpenChange: (open: boolean) => void;
  editingRule: ProxyRewriteRule | null;
  onEditRule: (rule: ProxyRewriteRule) => void;
  onReload: () => Promise<void>;
}

export function MatchReplaceRulesPanel({
  rules,
  loading,
  error = null,
  refreshError = null,
  canManage = false,
  canEnableCapture = false,
  roleLabel,
  trafficCaptureEnabled,
  enablingCapture,
  onEnableCapture,
  drawerOpen,
  onDrawerOpenChange,
  editingRule,
  onEditRule,
  onReload,
}: MatchReplaceRulesPanelProps) {
  const [revealedSecrets, setRevealedSecrets] = React.useState<
    Record<number, { match_pattern: string; replace_value: string }>
  >({});
  const [revealingId, setRevealingId] = React.useState<number | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<ProxyRewriteRule | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [reordering, setReordering] = React.useState(false);

  const activeCount = React.useMemo(() => rules.filter((r) => r.enabled).length, [rules]);
  const nextPriority = React.useMemo(() => {
    if (rules.length === 0) return 10;
    const maxP = Math.max(...rules.map((r) => r.priority));
    return Math.ceil((maxP + 10) / 10) * 10;
  }, [rules]);

  const toggleReveal = async (id: number) => {
    if (revealedSecrets[id]) {
      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    setRevealingId(id);
    try {
      const res = await api.revealTrafficRewriteRule(id);
      setRevealedSecrets((prev) => ({
        ...prev,
        [id]: { match_pattern: res.match_pattern, replace_value: res.replace_value },
      }));
    } catch (e) {
      toast.error(`获取敏感值失败：${formatApiError(e)}`);
    } finally {
      setRevealingId((cur) => (cur === id ? null : cur));
    }
  };

  const handleToggle = async (rule: ProxyRewriteRule, nextEnabled: boolean) => {
    try {
      await api.toggleTrafficRewriteRule(rule.id, nextEnabled);
      await onReload();
      toast.success(nextEnabled ? `已启用规则「${rule.name}」` : `已停用规则「${rule.name}」`);
    } catch (e) {
      toast.error(`切换失败：${formatApiError(e)}`);
    }
  };

  const handleMove = async (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= rules.length || reordering) return;
    const next = [...rules];
    const [moved] = next.splice(index, 1);
    next.splice(target, 0, moved);
    setReordering(true);
    try {
      await api.reorderTrafficRewriteRules(next.map((r) => r.id));
      await onReload();
    } catch (e) {
      toast.error(`调整优先级失败：${formatApiError(e)}`);
    } finally {
      setReordering(false);
    }
  };

  const handleSubmit = async (input: ProxyRewriteRuleUpdateInput) => {
    if (editingRule) {
      await api.updateTrafficRewriteRule(editingRule.id, input);
      setRevealedSecrets((prev) => {
        if (!(editingRule.id in prev)) return prev;
        const next = { ...prev };
        delete next[editingRule.id];
        return next;
      });
      toast.success("已更新替换规则并热重载到代理");
    } else {
      await api.createTrafficRewriteRule(input as ProxyRewriteRuleInput);
      toast.success("已新建替换规则并热重载到代理");
    }
    await onReload();
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    const target = pendingDelete;
    setDeleting(true);
    try {
      let res: { deleted: boolean; reload_error?: string };
      try {
        res = await api.deleteTrafficRewriteRule(target.id);
      } catch (e) {
        toast.error(`删除失败：${formatApiError(e)}`);
        return;
      }
      setPendingDelete(null);
      setRevealedSecrets((prev) => {
        if (!(target.id in prev)) return prev;
        const next = { ...prev };
        delete next[target.id];
        return next;
      });
      if (res.reload_error) {
        toast.warning(`规则「${target.name}」已从数据库删除，但代理热重载失败：${res.reload_error}`);
      } else {
        toast.success(`已删除规则「${target.name}」`);
      }
      try {
        await onReload();
      } catch (e) {
        toast.warning(`规则「${target.name}」已删除，但刷新列表失败：${formatApiError(e)}`);
      }
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      {!canManage ? (
        <PermissionNotice
          variant="banner"
          description={`当前角色为${formatRoleLabel(roleLabel)}，全局 Match & Replace 替换规则为只读，如需新增、调整、启停或查看敏感明文请联系管理员。`}
        />
      ) : null}

      {!trafficCaptureEnabled && activeCount > 0 ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <p className="font-medium text-amber-900 dark:text-amber-200">
                当前有 {activeCount} 条替换规则已启用，但「流量捕获」处于关闭状态
              </p>
              <p className="text-xs text-amber-800/80 dark:text-amber-300/80">
                Worker 的 HTTP 请求仅在开启流量捕获后经过内置 MITM 代理；开启后以上规则将立即生效。
              </p>
            </div>
          </div>
          {canEnableCapture ? (
            <Button size="sm" onClick={onEnableCapture} disabled={enablingCapture} className="shrink-0">
              {enablingCapture ? (
                <Loader2Icon className="size-3.5 animate-spin" />
              ) : (
                <RadioTowerIcon className="size-3.5" />
              )}
              一键开启流量捕获
            </Button>
          ) : null}
        </div>
      ) : null}

      {refreshError ? (
        <StaleDataBanner
          title="替换规则刷新失败"
          description={`${formatApiError(refreshError, "暂时无法获取最新替换规则")}（当前显示上次获取的数据）`}
          error={refreshError}
          onRetry={() => void onReload()}
          retrying={loading}
        />
      ) : null}

      {error && rules.length === 0 ? (
        <QueryErrorState
          title="替换规则加载失败"
          error={error}
          onRetry={() => void onReload()}
          retrying={loading}
          className="flex-1 justify-center bg-card"
        />
      ) : (
        <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
          <div className="min-h-0 flex-1 overflow-auto">
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-muted/40">
                <TableRow>
                  <TableHead className="w-28">优先级</TableHead>
                  <TableHead>名称</TableHead>
                  <TableHead>作用范围 (Host)</TableHead>
                  <TableHead className="w-24">位置</TableHead>
                  <TableHead className="w-32">动作</TableHead>
                  <TableHead>匹配 / 值</TableHead>
                  <TableHead className="w-20 text-center">启用</TableHead>
                  {canManage ? <TableHead className="w-24 text-right">操作</TableHead> : null}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((rule, index) => {
                  const sensitive = isSensitiveRewriteRule(rule);
                  const revealedData = canManage ? revealedSecrets[rule.id] : undefined;
                  const revealed = Boolean(revealedData);
                  const displayRule = revealedData ? { ...rule, ...revealedData } : rule;
                  const isEditing = canManage && drawerOpen && editingRule?.id === rule.id;
                  return (
                    <TableRow key={rule.id} className={cn(isEditing && "bg-accent/60")}>
                      <TableCell>
                        <div className="flex items-center gap-1">
                          <span className="w-8 font-mono text-xs text-muted-foreground tabular-nums">
                            {rule.priority}
                          </span>
                          {canManage ? (
                            <div className="flex items-center">
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-xs"
                                aria-label="上移优先级"
                                disabled={index === 0 || reordering}
                                onClick={() => void handleMove(index, -1)}
                              >
                                <ArrowUpIcon className="size-3" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-xs"
                                aria-label="下移优先级"
                                disabled={index === rules.length - 1 || reordering}
                                onClick={() => void handleMove(index, 1)}
                              >
                                <ArrowDownIcon className="size-3" />
                              </Button>
                            </div>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="font-medium">{rule.name}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="inline-block rounded border bg-muted/60 px-2 py-0.5 font-mono text-xs">
                            {rule.scope_pattern}
                          </span>
                          {rule.methods && rule.methods.length > 0 ? (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {rule.methods.join(",")}
                            </Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {REWRITE_SECTION_LABEL[rule.section] ?? rule.section}
                      </TableCell>
                      <TableCell>
                        <span
                          className={cn(
                            "inline-block rounded border px-2 py-0.5 text-xs font-medium",
                            rewriteActionBadgeClass(rule.action),
                          )}
                        >
                          {REWRITE_ACTION_LABEL[rule.action] ?? rule.action}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-xs">
                        <div className="inline-flex max-w-full items-center gap-1.5 font-mono text-xs text-foreground/90">
                          <span className="truncate">{formatRewriteMatchSummary(displayRule, revealed)}</span>
                          {canManage && sensitive ? (
                            <button
                              type="button"
                              disabled={revealingId === rule.id}
                              aria-label={revealed ? "隐藏敏感值" : "显示敏感值"}
                              onClick={() => void toggleReveal(rule.id)}
                              className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-50"
                            >
                              {revealingId === rule.id ? (
                                <Loader2Icon className="size-3.5 animate-spin" />
                              ) : revealed ? (
                                <EyeOffIcon className="size-3.5" />
                              ) : (
                                <EyeIcon className="size-3.5" />
                              )}
                            </button>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-center">
                        {canManage ? (
                          <Switch
                            aria-label={`启用规则 ${rule.name}`}
                            checked={rule.enabled}
                            onCheckedChange={(checked) => void handleToggle(rule, checked)}
                          />
                        ) : (
                          <Badge variant={rule.enabled ? "secondary" : "outline"} className="text-[11px] font-normal">
                            {rule.enabled ? "已启用" : "已停用"}
                          </Badge>
                        )}
                      </TableCell>
                      {canManage ? (
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑规则 ${rule.name}`}
                              onClick={() => onEditRule(rule)}
                            >
                              <PencilIcon className="size-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`删除规则 ${rule.name}`}
                              className="text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                              onClick={() => setPendingDelete(rule)}
                            >
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      ) : null}
                    </TableRow>
                  );
                })}
                {rules.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={canManage ? 8 : 7} className="py-12 text-center text-sm text-muted-foreground">
                      {loading
                        ? "加载替换规则中…"
                        : canManage
                          ? "暂无全局替换规则。点击右上角「新建规则」自动注入认证头、Cookie 或改写响应。"
                          : "暂无全局替换规则。"}
                    </TableCell>
                  </TableRow>
                ) : null}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {canManage ? (
        <>
          <RewriteRuleDrawer
            open={drawerOpen}
            onOpenChange={onDrawerOpenChange}
            editing={editingRule}
            defaultPriority={nextPriority}
            onReveal={(id) => api.revealTrafficRewriteRule(id)}
            onSubmit={handleSubmit}
          />

          <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>删除替换规则？</AlertDialogTitle>
                <AlertDialogDescription>
                  确定删除规则「{pendingDelete?.name}」（作用范围：{pendingDelete?.scope_pattern}
                  ）？删除后将立即从运行中的代理移除。
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
                <AlertDialogAction
                  variant="destructive"
                  disabled={deleting}
                  onClick={(e) => {
                    e.preventDefault();
                    void confirmDelete();
                  }}
                >
                  {deleting ? "删除中…" : "删除"}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </>
      ) : null}
    </div>
  );
}
