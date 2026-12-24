"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  AlertTriangleIcon,
  ArrowLeftRightIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CopyIcon,
  Link2Icon,
  Loader2Icon,
  MoreHorizontalIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PencilIcon,
  PlusIcon,
  SendIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { HttpDiffDialog } from "@/components/http-diff-dialog";
import { PermissionNotice } from "@/components/permissions/permission-guard";
import { QueryErrorState } from "@/components/query-state";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { formatApiError } from "@/lib/api-error";
import { formatRoleLabel } from "@/lib/auth";
import { formatBytes } from "@/lib/format";
import { httpStatusTone } from "@/lib/status";
import {
  buildRepeaterComparePair,
  countLines,
  defaultPortForScheme,
  extractMethodFromRawRequest,
  formatRepeaterTarget,
  parseRepeaterTarget,
  resolveActiveRepeaterTab,
} from "@/lib/traffic-repeater";
import type {
  Finding,
  FindingsPage,
  RepeaterHistoryEntry,
  RepeaterTab,
  TrafficEvidenceRole,
  UserRole,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const EVIDENCE_ROLES: Array<{ value: TrafficEvidenceRole; label: string }> = [
  { value: "verification", label: "补充验证" },
  { value: "proof", label: "漏洞证明" },
  { value: "baseline", label: "正常对照" },
  { value: "supporting", label: "辅助证据" },
];

function formatHistoryTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function BindRepeaterToFindingDialog({ entry, onClose }: { entry: RepeaterHistoryEntry; onClose: () => void }) {
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [data, setData] = React.useState<FindingsPage | null>(null);
  const [selected, setSelected] = React.useState<Finding | null>(null);
  const [role, setRole] = React.useState<TrafficEvidenceRole>("verification");
  const [note, setNote] = React.useState(`重放记录 #${entry.seq} (${entry.method} ${entry.status})`);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    const timer = window.setTimeout(() => {
      api
        .findingsPage({ page, pageSize: 15, query })
        .then((res) => {
          if (active) setData(res);
        })
        .catch((err: unknown) => {
          if (active) setError(formatApiError(err));
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }, 200);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [query, page]);

  async function handleBind() {
    if (!selected?.finding_id) return;
    setBusy(true);
    setError("");
    try {
      await api.bindRepeaterHistoryToFinding(entry.id, selected.finding_id, role, note.trim());
      toast.success(`已将重放记录 #${entry.seq} 绑定到漏洞 #${selected.finding_id}`);
      onClose();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>绑定重放记录到漏洞</DialogTitle>
          <DialogDescription>
            将重放记录 #{entry.seq}（{entry.method} · {entry.status}）保存为目标漏洞的不可变流量证据。
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="repeater-bind-query">查找漏洞</FieldLabel>
            <Input
              id="repeater-bind-query"
              placeholder="名称 / 摘要 / 漏洞类别"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="repeater-bind-role">证据用途</FieldLabel>
              <Select value={role} onValueChange={(v) => setRole(v as TrafficEvidenceRole)}>
                <SelectTrigger id="repeater-bind-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {EVIDENCE_ROLES.map((item) => (
                    <SelectItem key={item.value} value={item.value}>
                      {item.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="repeater-bind-note">说明备注</FieldLabel>
              <Input
                id="repeater-bind-note"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="例如：修复后复测返回 403"
              />
            </Field>
          </div>
        </FieldGroup>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <div className="flex max-h-[34vh] flex-col gap-2 overflow-auto" aria-busy={loading}>
          {(data?.items ?? []).map((f) => (
            <Button
              key={f.finding_id ?? f.id}
              type="button"
              variant={selected?.finding_id === f.finding_id ? "secondary" : "outline"}
              className="h-auto justify-start p-3 text-left whitespace-normal"
              aria-pressed={selected?.finding_id === f.finding_id}
              disabled={busy || !f.finding_id || f.inherited}
              onClick={() => setSelected(f)}
            >
              <span className="flex min-w-0 flex-col gap-1">
                <span className="font-medium">
                  #{f.finding_id ?? f.id} · {f.name || f.vulnclass}
                </span>
                <span className="line-clamp-2 text-xs text-muted-foreground">{f.summary}</span>
              </span>
            </Button>
          ))}
          {!data?.items.length ? (
            <p className="py-5 text-center text-sm text-muted-foreground">
              {loading ? "加载中…" : "没有匹配的漏洞，请先登记漏洞"}
            </p>
          ) : null}
        </div>
        <div className="flex items-center justify-between gap-2">
          <Button variant="outline" size="sm" disabled={loading || page <= 1} onClick={() => setPage((p) => p - 1)}>
            上一页
          </Button>
          <span className="text-xs text-muted-foreground tabular-nums">
            第 {page} 页 · 共 {data?.total ?? 0} 条
          </span>
          <Button
            variant="outline"
            size="sm"
            disabled={loading || page * 15 >= (data?.total ?? 0)}
            onClick={() => setPage((p) => p + 1)}
          >
            下一页
          </Button>
        </div>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            取消
          </Button>
          <Button disabled={busy || !selected} onClick={() => void handleBind()}>
            {busy ? "绑定中…" : "确认绑定"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface TrafficRepeaterPanelProps {
  canWrite: boolean;
  roleLabel: UserRole;
  preferredTabId: number | null;
  onPreferredTabConsumed?: () => void;
  reloadSignal?: number;
  onTrafficRecorded?: () => void;
}

export function TrafficRepeaterPanel({
  canWrite,
  roleLabel,
  preferredTabId,
  onPreferredTabConsumed,
  reloadSignal = 0,
  onTrafficRecorded,
}: TrafficRepeaterPanelProps) {
  const [tabs, setTabs] = React.useState<RepeaterTab[]>([]);
  const [tabsLoading, setTabsLoading] = React.useState(true);
  const [tabsError, setTabsError] = React.useState<unknown>(null);
  const [activeTabId, setActiveTabId] = React.useState<number | null>(preferredTabId);

  const [history, setHistory] = React.useState<RepeaterHistoryEntry[]>([]);
  const [historyLoading, setHistoryLoading] = React.useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = React.useState<number | null>(null);

  // Local editor draft state for the active tab.
  const [scheme, setScheme] = React.useState<"http" | "https">("https");
  const [targetInput, setTargetInput] = React.useState("");
  const [rawRequest, setRawRequest] = React.useState("");
  const [tlsVerify, setTlsVerify] = React.useState(false);
  const [followRedirects, setFollowRedirects] = React.useState(false);
  const [autoContentLength, setAutoContentLength] = React.useState(true);
  const [recordTraffic, setRecordTraffic] = React.useState(true);
  const [dirty, setDirty] = React.useState(false);

  const [railCollapsed, setRailCollapsed] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const [sendError, setSendError] = React.useState<string | null>(null);
  const [confirmWarning, setConfirmWarning] = React.useState<string | null>(null);

  const [renamingTab, setRenamingTab] = React.useState<RepeaterTab | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [savingRename, setSavingRename] = React.useState(false);

  const [comparing, setComparing] = React.useState(false);
  const [bindingEntry, setBindingEntry] = React.useState<RepeaterHistoryEntry | null>(null);

  const activeTab = React.useMemo(() => resolveActiveRepeaterTab(tabs, activeTabId), [tabs, activeTabId]);
  const currentTabId = activeTab?.id ?? null;
  const activeTabRef = React.useRef<RepeaterTab | null>(activeTab);
  activeTabRef.current = activeTab;

  const loadTabs = React.useCallback(
    async (selectId?: number | null) => {
      setTabsLoading(true);
      try {
        const res = await api.trafficRepeaterTabs();
        setTabs(res.tabs);
        setTabsError(null);
        setActiveTabId((prev) => {
          const wanted = selectId ?? preferredTabId ?? prev;
          const resolved = resolveActiveRepeaterTab(res.tabs, wanted);
          return resolved ? resolved.id : null;
        });
        if (preferredTabId !== null) {
          onPreferredTabConsumed?.();
        }
      } catch (err) {
        setTabsError(err);
      } finally {
        setTabsLoading(false);
      }
    },
    [preferredTabId, onPreferredTabConsumed],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadSignal intentionally triggers a fresh tab load when Send to Repeater is clicked.
  React.useEffect(() => {
    void loadTabs(preferredTabId);
  }, [loadTabs, preferredTabId, reloadSignal]);

  // Sync editor draft whenever the active tab changes.
  React.useEffect(() => {
    const tab = activeTabRef.current;
    if (currentTabId === null || !tab) {
      setTargetInput("");
      setRawRequest("");
      setDirty(false);
      return;
    }
    setScheme(tab.scheme === "http" ? "http" : "https");
    setTargetInput(formatRepeaterTarget(tab.host, tab.port, tab.scheme));
    setRawRequest(tab.raw_request);
    setTlsVerify(tab.tls_verify);
    setFollowRedirects(tab.follow_redirects);
    setAutoContentLength(tab.auto_content_length);
    setRecordTraffic(tab.record_traffic);
    setDirty(false);
    setSendError(null);
    setConfirmWarning(null);
  }, [currentTabId]);

  // Load send history for the active tab.
  React.useEffect(() => {
    if (currentTabId === null) {
      setHistory([]);
      setSelectedHistoryId(null);
      return;
    }
    let active = true;
    setHistoryLoading(true);
    api
      .trafficRepeaterHistory(currentTabId)
      .then((res) => {
        if (!active) return;
        setHistory(res.history);
        setSelectedHistoryId(res.history[0]?.id ?? null);
      })
      .catch((err) => {
        if (!active) return;
        toast.error(`加载发送历史失败：${formatApiError(err)}`);
      })
      .finally(() => {
        if (active) setHistoryLoading(false);
      });
    return () => {
      active = false;
    };
  }, [currentTabId]);

  // Debounced background save of edited draft so reloading preserves edits.
  React.useEffect(() => {
    if (!canWrite || !activeTab || !dirty) return;
    const { host, port } = parseRepeaterTarget(targetInput, scheme);
    const method = extractMethodFromRawRequest(rawRequest);
    const tabId = activeTab.id;
    const timer = window.setTimeout(() => {
      void api
        .updateTrafficRepeaterTab(tabId, {
          method,
          scheme,
          host,
          port,
          raw_request: rawRequest,
          tls_verify: tlsVerify,
          follow_redirects: followRedirects,
          auto_content_length: autoContentLength,
          record_traffic: recordTraffic,
        })
        .then((updated) => {
          setTabs((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
          setDirty(false);
        })
        .catch(() => {
          // Silent background save failure; explicit Send will surface errors.
        });
    }, 650);
    return () => window.clearTimeout(timer);
  }, [
    canWrite,
    activeTab,
    dirty,
    scheme,
    targetInput,
    rawRequest,
    tlsVerify,
    followRedirects,
    autoContentLength,
    recordTraffic,
  ]);

  const selectedHistory = React.useMemo(
    () => history.find((item) => item.id === selectedHistoryId) ?? history[0] ?? null,
    [history, selectedHistoryId],
  );
  const selectedHistoryIndex = React.useMemo(
    () => (selectedHistory ? history.findIndex((item) => item.id === selectedHistory.id) : -1),
    [history, selectedHistory],
  );

  const handleCreateTab = async () => {
    if (!canWrite) return;
    try {
      const created = await api.createTrafficRepeaterTab({
        name: `重放会话 ${tabs.length + 1}`,
        scheme: "https",
        host: "example.com",
        port: 443,
        raw_request: "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ARTEX-Repeater/1.0\r\nAccept: */*\r\n\r\n",
      });
      setTabs((prev) => [...prev, created]);
      setActiveTabId(created.id);
      toast.success("已新建重放会话");
    } catch (err) {
      toast.error(`新建失败：${formatApiError(err)}`);
    }
  };

  const handleDuplicateTab = async (tab: RepeaterTab) => {
    if (!canWrite) return;
    try {
      const copy = await api.duplicateTrafficRepeaterTab(tab.id);
      setTabs((prev) => [...prev, copy]);
      setActiveTabId(copy.id);
      toast.success(`已复制会话「${tab.name}」`);
    } catch (err) {
      toast.error(`复制失败：${formatApiError(err)}`);
    }
  };

  const handleDeleteTab = async (tab: RepeaterTab) => {
    if (!canWrite) return;
    try {
      await api.deleteTrafficRepeaterTab(tab.id);
      setTabs((prev) => {
        const next = prev.filter((item) => item.id !== tab.id);
        if (activeTabId === tab.id) {
          setActiveTabId(next[0]?.id ?? null);
        }
        return next;
      });
      toast.success(`已关闭会话「${tab.name}」`);
    } catch (err) {
      toast.error(`关闭失败：${formatApiError(err)}`);
    }
  };

  const handleSaveRename = async () => {
    if (!renamingTab || !renameValue.trim()) return;
    setSavingRename(true);
    try {
      const updated = await api.updateTrafficRepeaterTab(renamingTab.id, { name: renameValue.trim() });
      setTabs((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
      setRenamingTab(null);
      toast.success("会话已重命名");
    } catch (err) {
      toast.error(`重命名失败：${formatApiError(err)}`);
    } finally {
      setSavingRename(false);
    }
  };

  const executeSend = async (confirmPrivateTarget: boolean) => {
    if (!canWrite || !activeTab || sending) return;
    const { host, port } = parseRepeaterTarget(targetInput, scheme);
    if (!host) {
      setSendError("请先填写目标主机（例如 app.example.com:443）");
      return;
    }
    setSending(true);
    setSendError(null);
    if (confirmPrivateTarget) {
      setConfirmWarning(null);
    }
    try {
      const result = await api.sendTrafficRepeaterTab(activeTab.id, {
        scheme,
        host,
        port,
        raw_request: rawRequest,
        tls_verify: tlsVerify,
        follow_redirects: followRedirects,
        auto_content_length: autoContentLength,
        record_traffic: recordTraffic,
        confirm_private_target: confirmPrivateTarget,
      });
      if (!result.ok) {
        if (result.requiresConfirmation) {
          setConfirmWarning(result.warning);
          return;
        }
        setSendError(result.error);
        if (result.history) {
          const failedEntry = result.history;
          setHistory((prev) => [failedEntry, ...prev]);
          setSelectedHistoryId(failedEntry.id);
        }
        return;
      }
      const { entry, tab: updatedTab, truncated } = result.data;
      setConfirmWarning(null);
      setDirty(false);
      setRawRequest(entry.raw_request);
      setHistory((prev) => [entry, ...prev]);
      setSelectedHistoryId(entry.id);
      if (updatedTab) {
        setTabs((prev) => prev.map((t) => (t.id === updatedTab.id ? updatedTab : t)));
      }
      if (entry.recorded_traffic_id) {
        onTrafficRecorded?.();
      }
      if (truncated) {
        toast.warning("目标响应正文超出上限，已截断展示");
      }
    } finally {
      setSending(false);
    }
  };

  const selectHistoryEntry = (entry: RepeaterHistoryEntry) => {
    setSelectedHistoryId(entry.id);
    setRawRequest(entry.raw_request);
    setScheme(entry.scheme === "http" ? "http" : "https");
    setTargetInput(formatRepeaterTarget(entry.host, entry.port, entry.scheme));
    setDirty(false);
    setSendError(entry.error ? `该次重放失败：${entry.error}` : null);
    setConfirmWarning(null);
  };

  const stepHistory = (delta: number) => {
    // History is newest-first (index 0 = newest). Older = index + 1, Newer = index - 1.
    const nextIdx = selectedHistoryIndex + delta;
    if (nextIdx >= 0 && nextIdx < history.length) {
      selectHistoryEntry(history[nextIdx]);
    }
  };

  const comparePair = React.useMemo(
    () => buildRepeaterComparePair(history, selectedHistory?.id ?? null),
    [history, selectedHistory?.id],
  );

  const lineCount = Math.max(12, countLines(rawRequest));

  if (tabsLoading && tabs.length === 0) {
    return (
      <div className="flex h-[calc(100vh-14rem)] items-center justify-center rounded-xl border bg-card">
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" />
          正在加载重放会话…
        </div>
      </div>
    );
  }

  if (tabsError && tabs.length === 0) {
    return (
      <QueryErrorState
        title="重放会话加载失败"
        error={tabsError}
        onRetry={() => void loadTabs()}
        retrying={tabsLoading}
        className="h-[calc(100vh-14rem)] justify-center bg-card"
      />
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {!canWrite ? (
        <PermissionNotice
          variant="banner"
          description={`当前角色为${formatRoleLabel(roleLabel)}，重放器为只读视图，无权编辑会话或向目标发送实时 HTTP 请求；如需使用请联系运维或管理员。`}
        />
      ) : null}

      <div className="flex h-[calc(100vh-13.5rem)] min-h-[540px] min-w-0 gap-3 overflow-hidden">
        {/* Column 1: Collapsible Left Rail (Sessions + Send History) */}
        {railCollapsed ? (
          <div className="flex w-10 shrink-0 flex-col items-center rounded-xl border bg-card py-2">
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="展开重放会话与历史侧栏"
              onClick={() => setRailCollapsed(false)}
            >
              <PanelLeftOpenIcon className="size-4" />
            </Button>
          </div>
        ) : (
          <aside className="flex w-[240px] shrink-0 flex-col overflow-hidden rounded-xl border bg-card">
            {/* Repeater Sessions Header */}
            <div className="flex shrink-0 items-center justify-between gap-1.5 border-b px-3 py-2.5">
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="size-6"
                  aria-label="收起侧栏"
                  onClick={() => setRailCollapsed(true)}
                >
                  <PanelLeftCloseIcon className="size-3.5" />
                </Button>
                <span className="text-xs font-semibold">重放会话</span>
              </div>
              {canWrite ? (
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => void handleCreateTab()}
                  data-testid="repeater-new-tab-btn"
                >
                  <PlusIcon className="size-3" />
                  新建
                </Button>
              ) : null}
            </div>

            {/* Saved Repeater Tabs */}
            <div className="max-h-[46%] space-y-1 overflow-y-auto p-2" data-testid="repeater-tabs-list">
              {tabs.length === 0 ? (
                <div className="px-2 py-4 text-center text-xs text-muted-foreground">
                  暂无会话，点击「新建」或从捕获流量发送请求
                </div>
              ) : (
                tabs.map((tab) => {
                  const isActive = activeTab?.id === tab.id;
                  return (
                    <div
                      key={tab.id}
                      className={cn(
                        "group relative flex items-start rounded-lg border transition-colors",
                        isActive
                          ? "border-primary/35 bg-primary/8 text-foreground"
                          : "border-transparent hover:bg-muted/60",
                      )}
                    >
                      <button
                        type="button"
                        onClick={() => setActiveTabId(tab.id)}
                        className="flex min-w-0 flex-1 flex-col gap-1 px-2.5 py-2 text-left"
                        data-testid={`repeater-tab-item-${tab.id}`}
                      >
                        <div className="flex items-center justify-between gap-1.5 pr-5">
                          <Badge
                            variant={isActive ? "default" : "secondary"}
                            className="h-4 px-1.5 font-mono text-[10px] uppercase"
                          >
                            {tab.method}
                          </Badge>
                          {tab.last_status > 0 ? (
                            <Badge
                              variant="secondary"
                              className={cn(
                                "h-4 px-1.5 font-mono text-[10px] tabular-nums",
                                httpStatusTone(tab.last_status),
                              )}
                            >
                              {tab.last_status}
                            </Badge>
                          ) : null}
                        </div>
                        <span
                          className={cn(
                            "truncate font-mono text-xs",
                            isActive ? "font-medium text-foreground" : "text-muted-foreground",
                          )}
                          title={tab.name}
                        >
                          {tab.name}
                        </span>
                      </button>
                      {canWrite ? (
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              aria-label={`会话 ${tab.name} 更多操作`}
                              className="absolute top-1.5 right-1 size-6 opacity-60 group-hover:opacity-100"
                            >
                              <MoreHorizontalIcon className="size-3.5" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem
                              onClick={() => {
                                setRenamingTab(tab);
                                setRenameValue(tab.name);
                              }}
                            >
                              <PencilIcon className="size-3.5" />
                              重命名
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => void handleDuplicateTab(tab)}>
                              <CopyIcon className="size-3.5" />
                              复制会话
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem variant="destructive" onClick={() => void handleDeleteTab(tab)}>
                              <Trash2Icon className="size-3.5" />
                              关闭会话
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>

            <div className="mx-3 border-t" />

            {/* Send History Header */}
            <div className="flex shrink-0 items-center justify-between gap-1 px-3 py-2">
              <span className="text-xs font-semibold">发送历史</span>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="size-6"
                  aria-label="上一条历史"
                  title="步退到更早一次发送"
                  disabled={selectedHistoryIndex < 0 || selectedHistoryIndex >= history.length - 1}
                  onClick={() => stepHistory(1)}
                >
                  <ChevronLeftIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  className="size-6"
                  aria-label="下一条历史"
                  title="步进到较新一次发送"
                  disabled={selectedHistoryIndex <= 0}
                  onClick={() => stepHistory(-1)}
                >
                  <ChevronRightIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={history.length < 2}
                  onClick={() => setComparing(true)}
                  data-testid="repeater-compare-history-btn"
                >
                  对比历史
                </Button>
              </div>
            </div>

            {/* History List */}
            <div className="min-h-0 flex-1 space-y-1 overflow-y-auto px-2 pb-2" data-testid="repeater-history-list">
              {historyLoading ? (
                <div className="flex items-center gap-1.5 px-2 py-3 text-xs text-muted-foreground">
                  <Loader2Icon className="size-3 animate-spin" />
                  加载历史…
                </div>
              ) : history.length === 0 ? (
                <div className="px-2 py-4 text-center text-xs text-muted-foreground">
                  点击「发送」后自动记录每次重放
                </div>
              ) : (
                history.map((item) => {
                  const isSelected = selectedHistory?.id === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => selectHistoryEntry(item)}
                      className={cn(
                        "w-full rounded-lg border px-2.5 py-2 text-left transition-colors",
                        isSelected ? "border-border bg-muted/80" : "border-transparent hover:bg-muted/50",
                      )}
                      data-testid={`repeater-history-item-${item.seq}`}
                    >
                      <div className="flex items-center justify-between font-mono text-xs tabular-nums">
                        <span className={cn("font-medium", item.error ? "text-destructive" : "text-foreground")}>
                          #{item.seq} · {item.error ? "ERR" : item.status}
                        </span>
                        <span className="text-muted-foreground">{item.latency_ms}ms</span>
                      </div>
                      <div className="mt-0.5 flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                        <span>{formatBytes(item.resp_bytes, { maxUnit: "MB", zeroFallback: "0 B" })}</span>
                        <span>{formatHistoryTime(item.created_at)}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </aside>
        )}

        {/* Column 2 & 3: Request Editor & Response Viewer */}
        {!activeTab ? (
          <div className="flex min-w-0 flex-1 items-center justify-center rounded-xl border bg-card p-6">
            <Empty>
              <EmptyHeader>
                <EmptyTitle>开始交互式 HTTP 重放</EmptyTitle>
                <EmptyDescription>
                  新建一个重放会话，或在「捕获流量」与漏洞证据中点击「发送到重放器」即可载入完整请求报文。
                </EmptyDescription>
              </EmptyHeader>
              {canWrite ? (
                <Button size="sm" onClick={() => void handleCreateTab()}>
                  <PlusIcon className="size-3.5" />
                  新建重放会话
                </Button>
              ) : null}
            </Empty>
          </div>
        ) : (
          <div className="grid min-h-0 min-w-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-2">
            {/* Column 2: Center Request Pane */}
            <section className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
              {/* Target Toolbar */}
              <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2">
                <Select
                  value={scheme}
                  onValueChange={(v) => {
                    const nextScheme = v === "http" ? "http" : "https";
                    const parsed = parseRepeaterTarget(targetInput, scheme);
                    const oldDefault = defaultPortForScheme(scheme);
                    const nextPort = parsed.port === oldDefault ? defaultPortForScheme(nextScheme) : parsed.port;
                    setScheme(nextScheme);
                    if (parsed.host) {
                      setTargetInput(formatRepeaterTarget(parsed.host, nextPort, nextScheme));
                    }
                    setDirty(true);
                  }}
                  disabled={!canWrite}
                >
                  <SelectTrigger
                    aria-label="协议"
                    className="h-8 w-[84px] shrink-0 font-mono text-xs uppercase"
                    data-testid="repeater-scheme-select"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="https" className="font-mono text-xs">
                      HTTPS
                    </SelectItem>
                    <SelectItem value="http" className="font-mono text-xs">
                      HTTP
                    </SelectItem>
                  </SelectContent>
                </Select>

                <Input
                  aria-label="目标主机与端口"
                  placeholder="app.target.internal:443"
                  value={targetInput}
                  disabled={!canWrite}
                  onChange={(e) => {
                    setTargetInput(e.target.value);
                    setDirty(true);
                  }}
                  className="h-8 min-w-[140px] flex-1 font-mono text-xs"
                  data-testid="repeater-target-input"
                />

                <div className="flex items-center gap-2.5">
                  <div className="inline-flex items-center gap-1.5 text-xs text-muted-foreground select-none">
                    <Checkbox
                      id="repeater-opt-auto-cl"
                      checked={autoContentLength}
                      disabled={!canWrite}
                      onCheckedChange={(checked) => {
                        setAutoContentLength(checked === true);
                        setDirty(true);
                      }}
                    />
                    <label htmlFor="repeater-opt-auto-cl" className="cursor-pointer">
                      自动 Content-Length
                    </label>
                  </div>
                  <div className="inline-flex items-center gap-1.5 text-xs text-muted-foreground select-none">
                    <Checkbox
                      id="repeater-opt-follow-redirects"
                      checked={followRedirects}
                      disabled={!canWrite}
                      onCheckedChange={(checked) => {
                        setFollowRedirects(checked === true);
                        setDirty(true);
                      }}
                    />
                    <label htmlFor="repeater-opt-follow-redirects" className="cursor-pointer">
                      跟随重定向
                    </label>
                  </div>

                  <Popover>
                    <PopoverTrigger asChild>
                      <Button
                        type="button"
                        variant="outline"
                        size="icon-sm"
                        className="size-8"
                        aria-label="更多传输选项"
                        title="TLS 校验与流量记录选项"
                      >
                        <SlidersHorizontalIcon className="size-3.5" />
                      </Button>
                    </PopoverTrigger>
                    <PopoverContent align="end" className="w-60 space-y-3 p-3">
                      <div className="text-xs font-semibold">传输与记录选项</div>
                      <div className="flex items-start gap-2 text-xs">
                        <Checkbox
                          id="repeater-opt-tls-verify"
                          checked={tlsVerify}
                          disabled={!canWrite}
                          onCheckedChange={(checked) => {
                            setTlsVerify(checked === true);
                            setDirty(true);
                          }}
                          className="mt-0.5"
                        />
                        <label htmlFor="repeater-opt-tls-verify" className="cursor-pointer">
                          <span className="font-medium text-foreground">校验 TLS 证书</span>
                          <span className="block text-[11px] text-muted-foreground">
                            关闭时允许自签名或测试环境证书
                          </span>
                        </label>
                      </div>
                      <div className="flex items-start gap-2 text-xs">
                        <Checkbox
                          id="repeater-opt-record-traffic"
                          checked={recordTraffic}
                          disabled={!canWrite}
                          onCheckedChange={(checked) => {
                            setRecordTraffic(checked === true);
                            setDirty(true);
                          }}
                          className="mt-0.5"
                        />
                        <label htmlFor="repeater-opt-record-traffic" className="cursor-pointer">
                          <span className="font-medium text-foreground">记录到捕获流量</span>
                          <span className="block text-[11px] text-muted-foreground">
                            将重放请求与响应同步写入主流量历史
                          </span>
                        </label>
                      </div>
                    </PopoverContent>
                  </Popover>

                  <Button
                    type="button"
                    size="sm"
                    className="h-8 gap-1.5 px-3.5"
                    disabled={!canWrite || sending}
                    onClick={() => void executeSend(false)}
                    data-testid="repeater-send-btn"
                  >
                    {sending ? <Loader2Icon className="size-3.5 animate-spin" /> : <SendIcon className="size-3.5" />}
                    发送
                  </Button>
                </div>
              </div>

              {/* Target Confirmation Banner (Private/Internal SSRF Guardrail) */}
              {confirmWarning ? (
                <div className="shrink-0 border-b bg-amber-50/80 px-3 py-2.5 dark:bg-amber-950/30">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-start gap-2 text-xs text-amber-900 dark:text-amber-200">
                      <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
                      <span>{confirmWarning}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={sending}
                        onClick={() => setConfirmWarning(null)}
                      >
                        取消
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        disabled={sending}
                        onClick={() => void executeSend(true)}
                        data-testid="repeater-confirm-private-btn"
                      >
                        <ShieldCheckIcon className="size-3" />
                        确认并重放
                      </Button>
                    </div>
                  </div>
                </div>
              ) : null}

              {/* Inline Error Banner */}
              {sendError ? (
                <div className="shrink-0 border-b px-3 py-2">
                  <Alert variant="destructive" className="py-2">
                    <AlertCircleIcon className="size-4" />
                    <AlertTitle className="text-xs">重放失败</AlertTitle>
                    <AlertDescription className="text-xs">{sendError}</AlertDescription>
                  </Alert>
                </div>
              ) : null}

              {/* Raw HTTP Request Editor with Line Numbers */}
              <div className="flex min-h-0 flex-1 overflow-auto bg-background">
                <div
                  aria-hidden="true"
                  className="w-11 shrink-0 border-r bg-muted/35 py-3 pr-2 text-right font-mono text-xs leading-5 text-muted-foreground/75 tabular-nums select-none"
                >
                  {Array.from({ length: lineCount }, (_, idx) => (
                    <div key={idx + 1}>{idx + 1}</div>
                  ))}
                </div>
                <textarea
                  aria-label="原始 HTTP 请求编辑器"
                  value={rawRequest}
                  readOnly={!canWrite}
                  spellCheck={false}
                  wrap="off"
                  onChange={(e) => {
                    setRawRequest(e.target.value);
                    setDirty(true);
                  }}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && canWrite && !sending) {
                      e.preventDefault();
                      void executeSend(false);
                    }
                  }}
                  className="min-h-full w-full flex-1 resize-none overflow-x-auto whitespace-pre border-0 bg-transparent p-3 font-mono text-xs leading-5 text-foreground focus:outline-none"
                  data-testid="repeater-request-editor"
                />
              </div>
            </section>

            {/* Column 3: Right Live Response Pane */}
            <section className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
              {/* Response Header Bar */}
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
                <div className="flex items-center gap-2.5">
                  {selectedHistory ? (
                    <>
                      <Badge
                        variant="secondary"
                        className={cn(
                          "font-mono text-xs tabular-nums",
                          selectedHistory.error
                            ? "bg-destructive/15 text-destructive"
                            : httpStatusTone(selectedHistory.status),
                        )}
                        data-testid="repeater-response-status"
                      >
                        {selectedHistory.error
                          ? "请求失败"
                          : selectedHistory.status_text || String(selectedHistory.status)}
                      </Badge>
                      <div className="flex items-center gap-1.5 font-mono text-xs text-muted-foreground tabular-nums">
                        <span data-testid="repeater-response-latency">{selectedHistory.latency_ms} ms</span>
                        <span>·</span>
                        <span data-testid="repeater-response-size">
                          {formatBytes(selectedHistory.resp_bytes, { maxUnit: "MB", zeroFallback: "0 B" })}
                        </span>
                      </div>
                    </>
                  ) : (
                    <span className="text-xs text-muted-foreground">尚未发送请求</span>
                  )}
                </div>

                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={history.length < 2}
                    onClick={() => setComparing(true)}
                    data-testid="repeater-compare-response-btn"
                  >
                    <ArrowLeftRightIcon className="size-3" />
                    对比响应
                  </Button>
                  {canWrite ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={!selectedHistory || Boolean(selectedHistory.error)}
                      onClick={() => {
                        if (selectedHistory) setBindingEntry(selectedHistory);
                      }}
                      data-testid="repeater-bind-finding-btn"
                    >
                      <Link2Icon className="size-3" />
                      绑定到漏洞
                    </Button>
                  ) : null}
                </div>
              </div>

              {/* Syntax-Highlighted Read-Only Response */}
              <div className="min-h-0 flex-1 overflow-auto bg-background">
                {sending ? (
                  <div className="flex h-full items-center justify-center gap-2 text-xs text-muted-foreground">
                    <Loader2Icon className="size-4 animate-spin" />
                    正在向目标发送请求…
                  </div>
                ) : selectedHistory?.raw_response ? (
                  <HttpCodeBlock raw={selectedHistory.raw_response} kind="response" />
                ) : (
                  <div className="flex h-full items-center justify-center p-6 text-center text-xs text-muted-foreground">
                    {selectedHistory?.error
                      ? `该次重放未收到 HTTP 响应：${selectedHistory.error}`
                      : "编辑左侧原始 HTTP 请求后，点击「发送」（或按 Ctrl/Cmd + Enter）查看实时响应。"}
                  </div>
                )}
              </div>
            </section>
          </div>
        )}
      </div>

      {/* Rename Session Dialog */}
      <Dialog open={renamingTab !== null} onOpenChange={(open) => !open && !savingRename && setRenamingTab(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>重命名重放会话</DialogTitle>
            <DialogDescription>为当前重放会话设置更易识别的名称（如接口路径或测试场景）。</DialogDescription>
          </DialogHeader>
          <Input
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && renameValue.trim()) {
                e.preventDefault();
                void handleSaveRename();
              }
            }}
            placeholder="/api/v1/users/role"
            maxLength={120}
          />
          <DialogFooter>
            <Button variant="outline" disabled={savingRename} onClick={() => setRenamingTab(null)}>
              取消
            </Button>
            <Button disabled={savingRename || !renameValue.trim()} onClick={() => void handleSaveRename()}>
              {savingRename ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Diff Two Replay History Entries */}
      {comparing && history.length >= 2 ? (
        <HttpDiffDialog
          mode="repeater"
          open={comparing}
          entries={history}
          initialPair={comparePair ? [comparePair[0].id, comparePair[1].id] : undefined}
          onClose={() => setComparing(false)}
        />
      ) : null}

      {/* Bind Replay History Entry to Finding */}
      {bindingEntry ? <BindRepeaterToFindingDialog entry={bindingEntry} onClose={() => setBindingEntry(null)} /> : null}
    </div>
  );
}
