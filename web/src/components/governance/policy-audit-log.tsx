"use client";

import * as React from "react";

import {
  ChevronLeftIcon,
  ChevronRightIcon,
  EyeIcon,
  LockIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SearchIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PermissionNotice, RequirePermission } from "@/components/permissions/permission-guard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useGovernanceCapabilities } from "@/hooks/use-governance-capabilities";
import { api } from "@/lib/api";
import { formatRoleLabel } from "@/lib/auth";
import { formatTimestamp } from "@/lib/format";
import { createLatestRequestRunner, localDateRangeToUtcBounds } from "@/lib/policy-audit-log";
import type { GovernanceAuditEvent, GovernanceAuditFilter, GovernancePolicyStatus } from "@/lib/types";

const RESOURCE_TYPE_LABELS: Record<string, string> = {
  intercept_rule: "命令拦截规则",
  asset_intercept_rule: "资产拦截规则",
  task_intercept_rule: "任务拦截规则",
  intercept_tool_config: "工具拦截范围",
  intercept_judge: "模型兜底审批",
  settings: "全局系统设置",
  llm_profile: "模型配置",
  notify_channel: "通知渠道",
  task_archive: "任务归档",
};

const ACTION_LABELS: Record<string, { label: string; className: string }> = {
  "rule.created": { label: "新建规则", className: "border-emerald-400 text-emerald-700 dark:text-emerald-400" },
  "rule.updated": { label: "更新规则", className: "border-sky-400 text-sky-700 dark:text-sky-400" },
  "rule.toggled": { label: "切换启停", className: "border-amber-400 text-amber-700 dark:text-amber-400" },
  "rule.revoked": { label: "撤销规则", className: "border-destructive text-destructive" },
  "config.updated": { label: "更新配置", className: "border-violet-400 text-violet-700 dark:text-violet-400" },
  "profile.created": { label: "新建模型", className: "border-emerald-400 text-emerald-700 dark:text-emerald-400" },
  "profile.updated": { label: "更新模型", className: "border-sky-400 text-sky-700 dark:text-sky-400" },
  "profile.deleted": { label: "删除模型", className: "border-destructive text-destructive" },
  "profile.activated": { label: "切换默认模型", className: "border-violet-400 text-violet-700 dark:text-violet-400" },
  "channel.created": { label: "新建通知渠道", className: "border-emerald-400 text-emerald-700 dark:text-emerald-400" },
  "channel.updated": { label: "更新通知渠道", className: "border-sky-400 text-sky-700 dark:text-sky-400" },
  "channel.deleted": { label: "删除通知渠道", className: "border-destructive text-destructive" },
};

function ActionTag({ action }: { action: string }) {
  const meta = ACTION_LABELS[action];
  return (
    <Badge variant="outline" className={meta ? meta.className : "text-muted-foreground"}>
      {meta ? meta.label : action}
    </Badge>
  );
}

function formatSnapshot(snap: unknown): string {
  if (snap === null || snap === undefined) return "null（无变更前状态）";
  try {
    return JSON.stringify(snap, null, 2);
  } catch {
    return String(snap);
  }
}

function computeChangedKeys(before: unknown, after: unknown): string[] {
  const b = before && typeof before === "object" && !Array.isArray(before) ? (before as Record<string, unknown>) : {};
  const a = after && typeof after === "object" && !Array.isArray(after) ? (after as Record<string, unknown>) : {};
  const keys = new Set([...Object.keys(b), ...Object.keys(a)]);
  const changed: string[] = [];
  for (const k of keys) {
    if (JSON.stringify(b[k]) !== JSON.stringify(a[k])) {
      changed.push(k);
    }
  }
  return changed.sort();
}

export function PolicyAuditLogPanel({ defaultResourceType = "" }: { defaultResourceType?: string }) {
  const { role } = useCurrentUser();

  return (
    <RequirePermission
      capability="governance.audit.read"
      loadingFallback={
        <Card>
          <CardContent className="p-6 text-muted-foreground text-sm">正在校验权限…</CardContent>
        </Card>
      }
      fallback={
        <PermissionNotice
          variant="empty"
          title="策略审计日志权限受限"
          description={`查看治理策略审计日志需要审阅者 (reviewer) 或管理员 (admin) 权限，当前角色为${formatRoleLabel(role)}。`}
        />
      }
    >
      <PolicyAuditLogContent defaultResourceType={defaultResourceType} />
    </RequirePermission>
  );
}

function PolicyAuditLogContent({ defaultResourceType = "" }: { defaultResourceType?: string }) {
  const { canViewGovernanceAudit } = useGovernanceCapabilities();
  const [events, setEvents] = React.useState<GovernanceAuditEvent[]>([]);
  const [policyStatus, setPolicyStatus] = React.useState<GovernancePolicyStatus | null>(null);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const pageSize = 20;
  const [loading, setLoading] = React.useState(true);

  const [resourceType, setResourceType] = React.useState(defaultResourceType);
  const [action, setAction] = React.useState("");
  const [actor, setActor] = React.useState("");
  const [resourceId, setResourceId] = React.useState("");
  const [fromDate, setFromDate] = React.useState("");
  const [toDate, setToDate] = React.useState("");

  const [selected, setSelected] = React.useState<GovernanceAuditEvent | null>(null);
  const runnerRef = React.useRef<ReturnType<typeof createLatestRequestRunner> | null>(null);

  React.useEffect(() => {
    const runner = createLatestRequestRunner();
    runnerRef.current = runner;
    return () => {
      runner.dispose();
      if (runnerRef.current === runner) {
        runnerRef.current = null;
      }
    };
  }, []);

  const load = React.useCallback(async () => {
    if (!canViewGovernanceAudit) return;
    const runner = runnerRef.current;
    if (!runner) return;

    const filter: GovernanceAuditFilter = {};
    if (resourceType && resourceType !== "all") filter.resource_type = resourceType;
    if (action && action !== "all") filter.action = action;
    if (actor.trim()) filter.actor = actor.trim();
    if (resourceId.trim()) filter.resource_id = resourceId.trim();
    const dateBounds = localDateRangeToUtcBounds(fromDate, toDate);
    if (dateBounds.from) filter.from = dateBounds.from;
    if (dateBounds.to_before) filter.to_before = dateBounds.to_before;

    await runner.run(() => api.governanceAuditEvents(page, pageSize, filter), {
      onStart: () => setLoading(true),
      onSuccess: (res) => {
        setEvents(res.events);
        setTotal(res.total);
        if (res.policy_status) setPolicyStatus(res.policy_status);
      },
      onError: (e) => {
        toast.error("加载策略审计日志失败: " + (e as Error).message);
      },
      onFinish: () => setLoading(false),
    });
  }, [canViewGovernanceAudit, page, resourceType, action, actor, resourceId, fromDate, toDate]);

  React.useEffect(() => {
    if (!canViewGovernanceAudit) return;
    void load();
  }, [canViewGovernanceAudit, load]);

  function resetFilters() {
    setResourceType(defaultResourceType);
    setAction("");
    setActor("");
    setResourceId("");
    setFromDate("");
    setToDate("");
    setPage(1);
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const changedKeys = React.useMemo(
    () => (selected ? computeChangedKeys(selected.before_snapshot, selected.after_snapshot) : []),
    [selected],
  );

  return (
    <div className="flex flex-col gap-4">
      {/* 只读不可变提示条 */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/40 px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2 text-muted-foreground">
          <LockIcon className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
          <span>
            <strong className="font-medium text-foreground">只读不可变审计日志</strong> —
            所有策略规则与系统管理配置变更均与本日志在同一数据库事务中原子写入，数据库层禁止修改或删除记录，敏感凭据已自动脱敏。
          </span>
        </div>
        <span className="shrink-0 font-mono text-muted-foreground">共 {total} 条记录</span>
      </div>

      {/* 治理策略门控状态（PQ-4 决策不可撤销 / PQ-2 审批与审计留存） */}
      {policyStatus ? (
        <div className="grid gap-2 rounded-lg border bg-muted/20 px-4 py-3 text-xs sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium text-foreground">
                审批裁决撤销（{policyStatus.approval_decision_revocation.policy_id}）
              </span>
              <Badge variant="outline" className="text-[11px]">
                {policyStatus.approval_decision_revocation.mode} ·{" "}
                {policyStatus.approval_decision_revocation.enabled ? "已启用" : "策略门控默认关闭"}
              </Badge>
            </div>
            <p className="text-muted-foreground">{policyStatus.approval_decision_revocation.summary}</p>
          </div>
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium text-foreground">
                审批与治理留存（{policyStatus.audit_retention.policy_id}）
              </span>
              <Badge variant="outline" className="text-[11px]">
                归档资格：
                {policyStatus.audit_retention.approval_archival_eligibility_days > 0
                  ? `${policyStatus.audit_retention.approval_archival_eligibility_days} 天`
                  : "未启用 (0)"}
              </Badge>
              <Badge variant="outline" className="text-[11px]">
                自动删除：{policyStatus.audit_retention.approval_auto_delete_enabled ? "已开启" : "关闭"}
              </Badge>
            </div>
            <p className="text-muted-foreground">{policyStatus.audit_retention.summary}</p>
          </div>
        </div>
      ) : null}

      {/* 筛选栏 */}
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
        <Select
          value={resourceType || "all"}
          onValueChange={(v) => {
            setResourceType(v === "all" ? "" : v);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label="按资源类型筛选" className="h-8 text-xs">
            <SelectValue placeholder="资源类型" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部资源类型</SelectItem>
            {Object.entries(RESOURCE_TYPE_LABELS).map(([k, label]) => (
              <SelectItem key={k} value={k}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select
          value={action || "all"}
          onValueChange={(v) => {
            setAction(v === "all" ? "" : v);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label="按操作动作筛选" className="h-8 text-xs">
            <SelectValue placeholder="操作动作" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部动作</SelectItem>
            <SelectItem value="rule.created">新建规则</SelectItem>
            <SelectItem value="rule.updated">更新规则</SelectItem>
            <SelectItem value="rule.toggled">切换启停</SelectItem>
            <SelectItem value="rule.revoked">撤销规则</SelectItem>
            <SelectItem value="config.updated">更新配置</SelectItem>
          </SelectContent>
        </Select>

        <div className="relative">
          <SearchIcon className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            aria-label="按操作者筛选"
            className="h-8 pl-8 text-xs"
            placeholder="操作者（actor）"
            value={actor}
            onChange={(e) => {
              setActor(e.target.value);
              setPage(1);
            }}
          />
        </div>

        <Input
          aria-label="按资源 ID 筛选"
          className="h-8 text-xs"
          placeholder="资源 ID"
          value={resourceId}
          onChange={(e) => {
            setResourceId(e.target.value);
            setPage(1);
          }}
        />

        <Input
          type="date"
          className="h-8 text-xs"
          aria-label="起始日期"
          value={fromDate}
          onChange={(e) => {
            setFromDate(e.target.value);
            setPage(1);
          }}
        />

        <div className="flex items-center gap-1.5">
          <Input
            type="date"
            className="h-8 flex-1 text-xs"
            aria-label="结束日期"
            value={toDate}
            onChange={(e) => {
              setToDate(e.target.value);
              setPage(1);
            }}
          />
          <Button size="icon" variant="outline" className="h-8 w-8 shrink-0" title="重置筛选" onClick={resetFilters}>
            <RotateCcwIcon className="h-3.5 w-3.5" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="h-8 w-8 shrink-0"
            title="刷新"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCwIcon className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </Button>
        </div>
      </div>

      {/* 事件表格 */}
      <Card>
        <CardContent className="p-0">
          {loading ? (
            <p className="p-6 text-sm text-muted-foreground">加载审计日志中…</p>
          ) : events.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-14 text-center">
              <LockIcon className="h-7 w-7 text-muted-foreground/40" />
              <p className="text-sm text-muted-foreground">暂无符合条件的策略审计记录</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="w-[220px]">时间</TableHead>
                  <TableHead className="w-[100px]">动作</TableHead>
                  <TableHead className="w-[165px]">资源对象</TableHead>
                  <TableHead className="w-[180px]">操作者</TableHead>
                  <TableHead>变更原因</TableHead>
                  <TableHead className="w-[96px] text-right">快照对比</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev) => (
                  <TableRow key={ev.id}>
                    <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {formatTimestamp(ev.decided_at, { style: "audit-tz", invalidFallback: "raw" })}
                    </TableCell>
                    <TableCell>
                      <ActionTag action={ev.action} />
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5 text-xs">
                        <span className="font-medium">
                          {RESOURCE_TYPE_LABELS[ev.resource_type] ?? ev.resource_type}
                        </span>
                        <code className="rounded bg-muted px-1 py-0.5 text-[11px] text-muted-foreground">
                          #{ev.resource_id}
                        </code>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5 text-xs">
                        <span className="truncate max-w-[120px] font-medium" title={ev.actor}>
                          {ev.actor}
                        </span>
                        {ev.actor_role && (
                          <Badge variant="secondary" className="px-1 py-0 text-[10px]">
                            {ev.actor_role}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="max-w-[280px]">
                      <span className="block truncate text-xs text-muted-foreground" title={ev.reason || "—"}>
                        {ev.reason || "—"}
                      </span>
                    </TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="ghost" className="h-7 gap-1 text-xs" onClick={() => setSelected(ev)}>
                        <EyeIcon className="h-3.5 w-3.5" />
                        对比
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* 分页 */}
      {total > pageSize && (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>
            第 {page} / {totalPages} 页（共 {total} 条）
          </span>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              <ChevronLeftIcon className="h-3.5 w-3.5" />
              上一页
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              下一页
              <ChevronRightIcon className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}

      {/* Before / After 快照对比弹窗 */}
      <Dialog open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <DialogContent className="sm:max-w-3xl max-h-[85vh] flex flex-col overflow-hidden">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <span>策略变更快照对比</span>
              {selected && <ActionTag action={selected.action} />}
            </DialogTitle>
            {selected && (
              <DialogDescription className="text-xs font-mono">
                Event ID: {selected.event_id} ·{" "}
                {formatTimestamp(selected.decided_at, { style: "audit-tz", invalidFallback: "raw" })}
              </DialogDescription>
            )}
          </DialogHeader>

          {selected && (
            <div className="flex-1 min-h-0 overflow-y-auto space-y-4 pr-1">
              <div className="grid gap-2 rounded-lg border bg-muted/30 p-3 text-xs sm:grid-cols-3">
                <div>
                  <span className="text-muted-foreground">资源对象：</span>
                  <span className="font-medium">
                    {RESOURCE_TYPE_LABELS[selected.resource_type] ?? selected.resource_type} #{selected.resource_id}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">操作者：</span>
                  <span className="font-medium">
                    {selected.actor} ({selected.actor_role})
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">变更字段：</span>
                  <span className="font-mono">{changedKeys.length > 0 ? changedKeys.join(", ") : "无字段差异"}</span>
                </div>
                <div className="sm:col-span-3">
                  <span className="text-muted-foreground">变更原因：</span>
                  <span className="font-medium text-foreground">{selected.reason || "（未填写）"}</span>
                </div>
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-muted-foreground">变更前快照（Before）</p>
                  <pre className="max-h-[340px] overflow-auto rounded-md border bg-muted/40 p-3 text-[11px] leading-relaxed font-mono">
                    {formatSnapshot(selected.before_snapshot)}
                  </pre>
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-muted-foreground">变更后快照（After）</p>
                  <pre className="max-h-[340px] overflow-auto rounded-md border bg-muted/40 p-3 text-[11px] leading-relaxed font-mono">
                    {formatSnapshot(selected.after_snapshot)}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
