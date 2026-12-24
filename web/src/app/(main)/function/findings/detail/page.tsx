"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  ArrowUpRightIcon,
  CheckIcon,
  ClockIcon,
  Link2Icon,
  PencilIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import {
  FindingStatusTransitionDialog,
  type FindingStatusTransitionPayload,
} from "@/components/finding-status-transition-dialog";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { FindingTriageTimeline } from "@/components/finding-triage-timeline";
import { Markdown } from "@/components/markdown";
import { PermissionNotice } from "@/components/permissions/permission-guard";
import { DetailSkeleton, QueryErrorState, StaleDataBanner } from "@/components/query-state";
import { SectionErrorBoundary } from "@/components/section-error-boundary";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useAsyncQuery } from "@/hooks/use-async-query";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api, isNotFoundError } from "@/lib/api";
import { formatRoleLabel } from "@/lib/auth";
import {
  assigneeInitials,
  computeFindingSLASummary,
  DEFAULT_FINDING_SLA_POLICY,
  formatDateInputValue,
  formatShortMonthDay,
  RATIONALE_REQUIRED_STATUSES,
  slaPolicyDaysForSeverity,
  UNASSIGNED_ASSIGNEE,
} from "@/lib/finding-sla";
import { formatTimestamp } from "@/lib/format";
import { buildTabUrl, resolveTabParam } from "@/lib/navigation-utils";
import { statusMeta } from "@/lib/status";
import type { FindingAssignee, FindingSLAPolicy, FindingStatus, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { canEditFindingRecord, resolveFindingsPermissions } from "@/lib/workflow-permissions";

import { FindingLineageView } from "./lineage";

const FINDING_TAB_VALUES = ["overview", "lineage"] as const;
type FindingTabValue = (typeof FINDING_TAB_VALUES)[number];
const DEFAULT_FINDING_TAB: FindingTabValue = "overview";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const tab = resolveTabParam(searchParams.get("tab"), FINDING_TAB_VALUES, DEFAULT_FINDING_TAB);

  const handleTabChange = React.useCallback(
    (next: string) => {
      const validTab = resolveTabParam(next, FINDING_TAB_VALUES, DEFAULT_FINDING_TAB);
      if (validTab === tab && searchParams.get("tab") === validTab) return;
      router.push(buildTabUrl(pathname, searchParams, validTab), { scroll: false });
    },
    [pathname, router, searchParams, tab],
  );

  const fetchFinding = React.useCallback(() => api.getFinding(id, contextTaskId || undefined), [contextTaskId, id]);
  const findingQuery = useAsyncQuery(fetchFinding, {
    enabled: Boolean(id),
    resetKey: `${id}:${contextTaskId}`,
  });
  const finding = findingQuery.data;
  const setFinding = findingQuery.setData;
  const reload = findingQuery.retry;

  const currentUser = useCurrentUser();
  const [assignees, setAssignees] = React.useState<FindingAssignee[]>([]);
  const [slaPolicy, setSlaPolicy] = React.useState<FindingSLAPolicy>(DEFAULT_FINDING_SLA_POLICY);
  const [timelineVersion, setTimelineVersion] = React.useState(0);
  const [pendingStatus, setPendingStatus] = React.useState<FindingStatus | null>(null);
  const [submittingTransition, setSubmittingTransition] = React.useState(false);

  const [editingSLA, setEditingSLA] = React.useState(false);
  const [slaDueInput, setSlaDueInput] = React.useState("");
  const [savingSLA, setSavingSLA] = React.useState(false);

  const [editingRiskUntil, setEditingRiskUntil] = React.useState(false);
  const [riskUntilInput, setRiskUntilInput] = React.useState("");
  const [savingRiskUntil, setSavingRiskUntil] = React.useState(false);

  const [editingDuplicate, setEditingDuplicate] = React.useState(false);
  const [duplicateInput, setDuplicateInput] = React.useState("");
  const [savingDuplicate, setSavingDuplicate] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    api
      .findingAssignees()
      .then((list) => {
        if (active) setAssignees(list);
      })
      .catch(() => undefined);
    api
      .findingSLAPolicy()
      .then((policy) => {
        if (active) setSlaPolicy(policy);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  const { canWriteFindings, showReadOnlyNotice } = resolveFindingsPermissions(currentUser, currentUser.loading);
  const canEdit = canEditFindingRecord(finding, canWriteFindings);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || !canEdit || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        setTimelineVersion((v) => v + 1);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [canEdit, finding, id, setFinding],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || !canEdit || next === finding.status) return;
      if (RATIONALE_REQUIRED_STATUSES.has(next)) {
        setPendingStatus(next);
        return;
      }
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        setTimelineVersion((v) => v + 1);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [canEdit, finding, id, setFinding],
  );

  const submitStatusTransition = React.useCallback(
    async (payload: FindingStatusTransitionPayload) => {
      if (!finding || !canEdit) return;
      setSubmittingTransition(true);
      try {
        const updated = await api.updateFinding(id, payload);
        setFinding(updated);
        setPendingStatus(null);
        setTimelineVersion((v) => v + 1);
        toast.success(`处理状态已改为「${statusMeta("finding", payload.status).label}」`);
      } catch (e) {
        toast.error("更新失败：" + (e as Error).message);
      } finally {
        setSubmittingTransition(false);
      }
    },
    [canEdit, finding, id, setFinding],
  );

  const changeAssignee = React.useCallback(
    async (value: string) => {
      if (!finding || !canEdit) return;
      const nextId = value === UNASSIGNED_ASSIGNEE ? null : value;
      if ((finding.assignee_id ?? null) === nextId) return;
      try {
        const updated = await api.updateFinding(id, { assignee_id: nextId });
        setFinding(updated);
        setTimelineVersion((v) => v + 1);
        toast.success(
          nextId
            ? `负责人已指派为「${updated.assignee_name || updated.assignee_username || nextId}」`
            : "已取消负责人指派",
        );
      } catch (e) {
        toast.error("更新负责人失败：" + (e as Error).message);
      }
    },
    [canEdit, finding, id, setFinding],
  );

  const saveSLADueAt = React.useCallback(async () => {
    if (!finding || !canEdit) return;
    setSavingSLA(true);
    try {
      const updated = await api.updateFinding(id, { sla_due_at: slaDueInput.trim() || null });
      setFinding(updated);
      setEditingSLA(false);
      setTimelineVersion((v) => v + 1);
      toast.success(slaDueInput.trim() ? "已更新修复 SLA 截止日期" : "已清除自定义 SLA 截止日期");
    } catch (e) {
      toast.error("更新 SLA 失败：" + (e as Error).message);
    } finally {
      setSavingSLA(false);
    }
  }, [canEdit, finding, id, setFinding, slaDueInput]);

  const saveRiskAcceptedUntil = React.useCallback(async () => {
    if (!finding || !canEdit) return;
    setSavingRiskUntil(true);
    try {
      const updated = await api.updateFinding(id, { risk_accepted_until: riskUntilInput.trim() || null });
      setFinding(updated);
      setEditingRiskUntil(false);
      setTimelineVersion((v) => v + 1);
      toast.success(riskUntilInput.trim() ? "已更新风险接受截止日期" : "已清除风险接受截止日期");
    } catch (e) {
      toast.error("更新风险接受截止日期失败：" + (e as Error).message);
    } finally {
      setSavingRiskUntil(false);
    }
  }, [canEdit, finding, id, riskUntilInput, setFinding]);

  const saveDuplicateOf = React.useCallback(async () => {
    if (!finding || !canEdit) return;
    const clean = duplicateInput.trim().replace(/^#/, "");
    if (clean && (!/^\d+$/.test(clean) || Number(clean) <= 0)) {
      toast.error("规范漏洞 ID 必须为正整数");
      return;
    }
    if (clean === id) {
      toast.error("漏洞不能将自身标记为重复项");
      return;
    }
    setSavingDuplicate(true);
    try {
      const updated = await api.updateFinding(id, { duplicate_of: clean || null });
      setFinding(updated);
      setEditingDuplicate(false);
      setTimelineVersion((v) => v + 1);
      toast.success(clean ? `已关联重复自 #${clean}` : "已清除重复漏洞关联");
    } catch (e) {
      toast.error("更新重复关联失败：" + (e as Error).message);
    } finally {
      setSavingDuplicate(false);
    }
  }, [canEdit, duplicateInput, finding, id, setFinding]);

  const backButton = (
    <Button asChild variant="outline" size="sm">
      <Link href="/function/findings">
        <ArrowLeftIcon data-icon="inline-start" /> 返回发现列表
      </Link>
    </Button>
  );

  if (!id) {
    return (
      <div className="flex flex-1 items-center justify-center p-6">
        <Empty className="max-w-md border py-12">
          <EmptyHeader>
            <EmptyTitle>未指定发现</EmptyTitle>
            <EmptyDescription>链接缺少有效的发现 ID，请返回发现列表重新选择。</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>{backButton}</EmptyContent>
        </Empty>
      </div>
    );
  }

  if (findingQuery.status === "loading" && !finding) {
    return <DetailSkeleton />;
  }

  if (findingQuery.status === "error" && !finding) {
    if (isNotFoundError(findingQuery.error)) {
      return (
        <div className="flex flex-1 items-center justify-center p-6">
          <Empty className="max-w-md border py-12">
            <EmptyHeader>
              <EmptyTitle>未找到发现 {id}</EmptyTitle>
              <EmptyDescription>该漏洞记录可能已被删除或不存在。</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>{backButton}</EmptyContent>
          </Empty>
        </div>
      );
    }
    return (
      <div className="flex flex-1 items-center justify-center p-6">
        <QueryErrorState
          title="漏洞详情加载失败"
          error={findingQuery.error}
          onRetry={reload}
          retrying={findingQuery.isRefreshing}
          secondaryAction={backButton}
          className="max-w-lg"
        />
      </div>
    );
  }

  if (!finding) {
    return <DetailSkeleton />;
  }

  const title = finding.name || finding.vulnclass || "未分类";
  const slaSummary = computeFindingSLASummary(finding.status, finding.sla_due_at);
  const slaPolicyDays = slaPolicyDaysForSeverity(finding.severity, slaPolicy);
  const assigneeLabel = finding.assignee_name || finding.assignee_username || "";

  return (
    <Tabs
      value={tab}
      onValueChange={handleTabChange}
      data-content-padding="false"
      className="flex flex-1 flex-col gap-0"
    >
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6 [html[data-navbar-style=sticky]_&]:top-12">
        <div className="flex flex-wrap items-center gap-2">
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {(slaSummary.state === "overdue" || slaSummary.state === "due_soon" || slaSummary.state === "on_track") && (
            <Badge
              variant="outline"
              className={cn(
                "gap-1 font-normal",
                slaSummary.state === "overdue" && "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
                slaSummary.state === "due_soon" &&
                  "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                slaSummary.state === "on_track" &&
                  "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
              )}
            >
              <ClockIcon className="size-3" />
              SLA {slaSummary.shortLabel}
            </Badge>
          )}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="lineage">链路图</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {showReadOnlyNotice ? (
          <PermissionNotice
            variant="banner"
            className="mb-4"
            description={`当前角色为${formatRoleLabel(currentUser.role)}，漏洞详情为只读，严重等级、状态流转、指派、SLA 与复测操作仅限运维或管理员操作。`}
          />
        ) : null}
        {Boolean(findingQuery.refreshError) && (
          <StaleDataBanner
            title="漏洞详情刷新失败，当前显示的是上次获取的数据"
            error={findingQuery.refreshError}
            onRetry={reload}
            retrying={findingQuery.isRefreshing}
            className="mb-4"
          />
        )}
        {/* 概览：左（摘要 + 研判时间线 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">摘要</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </CardContent>
              </Card>
              <FindingTriageTimeline
                key={`triage-${id}`}
                findingId={id}
                readOnly={!canEdit}
                refreshTrigger={timelineVersion}
              />
              <FindingRetestPanel key={id} findingId={id} readOnly={!canEdit} onCompleted={reload} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">证据 / PoC</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">（无证据）</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={!canEdit}
                onChanged={reload}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">详细报告</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage="已复制详细报告" />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <SectionErrorBoundary resetKeys={[finding.id]} title="详细报告渲染失败">
                      <Markdown text={finding.report} />
                    </SectionErrorBoundary>
                  ) : (
                    <p className="text-sm text-muted-foreground">暂无详细报告。</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24 [html[data-navbar-style=sticky]_&]:lg:top-36">
              <CardHeader>
                <CardTitle className="text-sm">状态</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label="漏洞 ID">
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label="严重等级">
                  {!canEdit ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger
                        size="sm"
                        aria-label="严重等级"
                        className="h-7 w-auto border-none px-1 shadow-none"
                      >
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label="处理状态">
                  {!canEdit ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger
                        size="sm"
                        aria-label="处理状态"
                        className="h-7 w-auto border-none px-1 shadow-none"
                      >
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 负责人 */}
                <FieldRow label="负责人">
                  {!canEdit ? (
                    assigneeLabel ? (
                      <span className="inline-flex items-center gap-1.5 text-sm font-medium">
                        <span className="inline-flex size-5 items-center justify-center rounded-full bg-primary/10 text-[10px] font-semibold text-primary">
                          {assigneeInitials(finding.assignee_name, finding.assignee_username)}
                        </span>
                        {assigneeLabel}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">未指派</span>
                    )
                  ) : (
                    <Select
                      value={finding.assignee_id || UNASSIGNED_ASSIGNEE}
                      onValueChange={(v) => void changeAssignee(v)}
                    >
                      <SelectTrigger
                        size="sm"
                        aria-label="负责人"
                        className="h-7 w-auto max-w-[13rem] border-none px-1 shadow-none"
                      >
                        {assigneeLabel ? (
                          <span className="inline-flex items-center gap-1.5 truncate text-sm font-medium">
                            <span className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[10px] font-semibold text-primary">
                              {assigneeInitials(finding.assignee_name, finding.assignee_username)}
                            </span>
                            <span className="truncate">{assigneeLabel}</span>
                          </span>
                        ) : (
                          <span className="text-muted-foreground">未指派</span>
                        )}
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          <SelectItem value={UNASSIGNED_ASSIGNEE}>未指派</SelectItem>
                          {assignees.map((u) => (
                            <SelectItem key={u.id} value={u.id}>
                              {u.display_name || u.username}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 修复 SLA */}
                <div className="flex flex-col gap-2 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">修复 SLA</span>
                    {canEdit && !editingSLA && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-6 text-muted-foreground hover:text-foreground"
                        aria-label="编辑 SLA 截止日期"
                        onClick={() => {
                          setSlaDueInput(formatDateInputValue(finding.sla_due_at));
                          setEditingSLA(true);
                        }}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                    )}
                  </div>
                  <div
                    className={cn(
                      "rounded-md border px-2.5 py-2 text-xs",
                      slaSummary.state === "overdue" &&
                        "border-rose-500/30 bg-rose-500/10 text-rose-800 dark:text-rose-200",
                      slaSummary.state === "due_soon" &&
                        "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
                      slaSummary.state === "on_track" &&
                        "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200",
                      (slaSummary.state === "closed" || slaSummary.state === "none") &&
                        "border-border bg-muted/40 text-muted-foreground",
                    )}
                  >
                    <div className="flex items-center gap-1.5 font-medium">
                      <ClockIcon className="size-3.5 shrink-0" />
                      <span>{slaSummary.label}</span>
                    </div>
                    <p className="mt-1 text-[11px] opacity-80">
                      策略：{statusMeta("severity", finding.severity).label} {slaPolicyDays} 天
                    </p>
                  </div>
                  {editingSLA && canEdit && (
                    <div className="flex items-center gap-1.5">
                      <Input
                        type="date"
                        value={slaDueInput}
                        onChange={(e) => setSlaDueInput(e.target.value)}
                        aria-label="自定义 SLA 截止日期"
                        className="h-7 flex-1 text-xs"
                        disabled={savingSLA}
                      />
                      <Button
                        type="button"
                        size="icon"
                        className="size-7"
                        disabled={savingSLA}
                        aria-label="保存 SLA 截止日期"
                        onClick={() => void saveSLADueAt()}
                      >
                        <CheckIcon className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        className="size-7"
                        disabled={savingSLA}
                        aria-label="取消编辑 SLA"
                        onClick={() => setEditingSLA(false)}
                      >
                        <XIcon className="size-3.5" />
                      </Button>
                    </div>
                  )}
                </div>

                {/* 风险接受截止（当状态为 risk_accepted 或已设置时显示） */}
                {(finding.status === "risk_accepted" || finding.risk_accepted_until) && (
                  <FieldRow label="风险接受截止">
                    {editingRiskUntil && canEdit ? (
                      <div className="flex items-center gap-1">
                        <Input
                          type="date"
                          value={riskUntilInput}
                          onChange={(e) => setRiskUntilInput(e.target.value)}
                          aria-label="风险接受截止日期"
                          className="h-7 w-32 text-xs"
                          disabled={savingRiskUntil}
                        />
                        <Button
                          type="button"
                          size="icon"
                          className="size-7"
                          disabled={savingRiskUntil}
                          aria-label="保存风险接受截止日期"
                          onClick={() => void saveRiskAcceptedUntil()}
                        >
                          <CheckIcon className="size-3.5" />
                        </Button>
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          className="size-7"
                          disabled={savingRiskUntil}
                          aria-label="取消"
                          onClick={() => setEditingRiskUntil(false)}
                        >
                          <XIcon className="size-3.5" />
                        </Button>
                      </div>
                    ) : (
                      <div className="flex items-center gap-1">
                        <span className="tabular-nums text-xs">
                          {finding.risk_accepted_until
                            ? formatShortMonthDay(finding.risk_accepted_until) || finding.risk_accepted_until
                            : "未设置"}
                        </span>
                        {canEdit && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            className="size-6 text-muted-foreground hover:text-foreground"
                            aria-label="编辑风险接受截止日期"
                            onClick={() => {
                              setRiskUntilInput(formatDateInputValue(finding.risk_accepted_until));
                              setEditingRiskUntil(true);
                            }}
                          >
                            <PencilIcon className="size-3" />
                          </Button>
                        )}
                      </div>
                    )}
                  </FieldRow>
                )}

                {/* 重复自 */}
                <FieldRow label="重复自">
                  {editingDuplicate && canEdit ? (
                    <div className="flex items-center gap-1">
                      <Input
                        value={duplicateInput}
                        onChange={(e) => setDuplicateInput(e.target.value)}
                        placeholder="规范漏洞 ID"
                        aria-label="重复自漏洞 ID"
                        className="h-7 w-28 font-mono text-xs"
                        disabled={savingDuplicate}
                      />
                      <Button
                        type="button"
                        size="icon"
                        className="size-7"
                        disabled={savingDuplicate}
                        aria-label="保存重复关联"
                        onClick={() => void saveDuplicateOf()}
                      >
                        <CheckIcon className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        className="size-7"
                        disabled={savingDuplicate}
                        aria-label="取消"
                        onClick={() => setEditingDuplicate(false)}
                      >
                        <XIcon className="size-3.5" />
                      </Button>
                    </div>
                  ) : (
                    <div className="flex items-center gap-1">
                      {finding.duplicate_of ? (
                        <Link
                          href={`/function/findings/detail?id=${finding.duplicate_of}`}
                          className="inline-flex max-w-[12rem] items-center gap-1 font-mono text-xs text-primary hover:underline"
                          title={finding.duplicate_of_name || `#${finding.duplicate_of}`}
                        >
                          <Link2Icon className="size-3 shrink-0" />
                          <span className="truncate">
                            #{finding.duplicate_of}
                            {finding.duplicate_of_name ? ` · ${finding.duplicate_of_name}` : ""}
                          </span>
                        </Link>
                      ) : (
                        <span className="text-xs text-muted-foreground">无</span>
                      )}
                      {canEdit && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="size-6 text-muted-foreground hover:text-foreground"
                          aria-label="编辑重复漏洞关联"
                          onClick={() => {
                            setDuplicateInput(finding.duplicate_of ?? "");
                            setEditingDuplicate(true);
                          }}
                        >
                          <PencilIcon className="size-3" />
                        </Button>
                      )}
                    </div>
                  )}
                </FieldRow>

                {/* 漏洞类型 */}
                <FieldRow label="漏洞类型">
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 涉及资产 */}
                <FieldRow label="涉及资产">
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label="所属任务">
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">—（任务已删除）</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label="发现时间">
                  <span className="tabular-nums">{formatTimestamp(finding.ts, { style: "zh-full" })}</span>
                </FieldRow>

                {finding.last_status_updated_by && (
                  <FieldRow label="最后研判">
                    <span className="text-xs text-muted-foreground">
                      {finding.last_status_updated_by}
                      {finding.last_status_updated_at
                        ? ` · ${formatTimestamp(finding.last_status_updated_at, { style: "zh-short" })}`
                        : ""}
                    </span>
                  </FieldRow>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <SectionErrorBoundary resetKeys={[finding.id]} title="攻击链路图渲染失败">
            <FindingLineageView findingId={finding.id} />
          </SectionErrorBoundary>
        </TabsContent>
      </div>

      {pendingStatus && (
        <FindingStatusTransitionDialog
          open={pendingStatus !== null}
          findingId={finding.id}
          findingTitle={title}
          targetStatus={pendingStatus}
          initialDuplicateOf={finding.duplicate_of ?? ""}
          initialRiskAcceptedUntil={finding.risk_accepted_until ?? ""}
          submitting={submittingTransition}
          onClose={() => setPendingStatus(null)}
          onSubmit={submitStatusTransition}
        />
      )}
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
