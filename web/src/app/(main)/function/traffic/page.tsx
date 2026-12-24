"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  ArrowDownWideNarrowIcon,
  ArrowLeftRightIcon,
  ArrowUpNarrowWideIcon,
  DownloadIcon,
  EraserIcon,
  FilterXIcon,
  ListChecksIcon,
  Loader2Icon,
  PlusIcon,
  RadioTowerIcon,
  Repeat2Icon,
  SearchIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { HttpDiffDialog } from "@/components/http-diff-dialog";
import { LinkTrafficDialog } from "@/components/link-traffic-dialog";
import { MatchReplaceRulesPanel } from "@/components/match-replace-rules-panel";
import { PermissionNotice } from "@/components/permissions/permission-guard";
import { QueryErrorState, StaleDataBanner } from "@/components/query-state";
import { TrafficFilterStrip } from "@/components/traffic-filter-strip";
import { TrafficRepeaterPanel } from "@/components/traffic-repeater-panel";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { CompactPagination } from "@/components/ui/pagination";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TableRowTrigger } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useVisibilityPoll, type VisibilityPollContext } from "@/hooks/use-visibility-poll";
import { api } from "@/lib/api";
import { formatApiError } from "@/lib/api-error";
import { formatRoleLabel } from "@/lib/auth";
import { formatBytes, formatTimestamp } from "@/lib/format";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { httpStatusTone } from "@/lib/status";
import {
  formatTrafficDeleteError,
  formatTrafficDeleteSuccess,
  getTrafficHeaderState,
  resolveRewriteRulesError,
  resolveTrafficPollOutcome,
  type TrafficDeleteMode,
} from "@/lib/traffic-error-state";
import {
  buildExclusionChips,
  buildTrafficPageUrl,
  clearDeletedPresetFromState,
  DEFAULT_TRAFFIC_FILTER_STATE,
  filterConfigToState,
  hasAnyTrafficFilter,
  normalizeTokenList,
  parseTrafficFiltersFromSearch,
  stateToFilterConfig,
  type TrafficFilterState,
} from "@/lib/traffic-filters";
import { executeHarExport } from "@/lib/traffic-har-export";
import type {
  ProxyRewriteRule,
  Task,
  TrafficDetail,
  TrafficExchange,
  TrafficFilterPreset,
  TrafficFilterPresetVisibility,
  TrafficHost,
  TrafficResp,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { canExecuteTrafficDelete, resolveTrafficPermissions } from "@/lib/workflow-permissions";

function MethodBadge({ method }: { method: string }) {
  return <Badge className="shrink-0 font-mono">{method}</Badge>;
}

// Older captures may predate Host persistence because net/http keeps Host
// outside Request.Header. Fill it for display while newly recorded traffic is
// fixed at the recorder layer as well.
function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try {
    host = new URL(exchange.url).host || host;
  } catch {
    // Relative or legacy URLs fall back to the indexed host.
  }
  const newline = raw.includes("\r\n") ? "\r\n" : "\n";
  const firstLineEnd = raw.indexOf(newline);
  if (firstLineEnd < 0) return `${raw}${newline}Host: ${host}`;
  return `${raw.slice(0, firstLineEnd + newline.length)}Host: ${host}${newline}${raw.slice(firstLineEnd + newline.length)}`;
}

// Fixed method set (server filters exact-match); avoids deriving options from a
// single page, which would only ever list the methods on that page.
const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const PAGE_SIZES = [25, 50, 100, 200];
type HostCountSortDirection = "asc" | "desc";

// Server-sortable columns. The list is sent to the backend verbatim as `sort`,
// which whitelists these same names, so keep them in sync with traffic.Page.
const SORT_FIELDS = ["ts", "status", "resp_len"] as const;
type SortField = (typeof SORT_FIELDS)[number];
const SORT_STORAGE_KEY = "traffic-sort";

// Status-class buckets for the filter dropdown; the value is sent as `status`,
// which the backend reads as either an exact code or an "Nxx" class band.
const STATUS_BUCKETS = ["2xx", "3xx", "4xx", "5xx"];

export default function TrafficPage() {
  const currentUser = useCurrentUser();
  const trafficPerms = resolveTrafficPermissions(currentUser, currentUser.loading);
  const {
    canManageRewriteRules,
    canWriteSettings,
    canDeleteTraffic,
    canDeleteAllTraffic,
    canWritePresets,
    canUseRepeater,
    showPermissionNotice: showTrafficPermissionNotice,
  } = trafficPerms;
  const [activeTab, setActiveTab] = React.useState<"captured" | "rules" | "repeater">("captured");
  const [preferredRepeaterTabId, setPreferredRepeaterTabId] = React.useState<number | null>(null);
  const [repeaterReloadSignal, setRepeaterReloadSignal] = React.useState(0);
  const [sendingToRepeater, setSendingToRepeater] = React.useState(false);
  const [tabHydrated, setTabHydrated] = React.useState(false);
  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const tabParam = params.get("tab");
    if (tabParam === "rules" || tabParam === "repeater") {
      setActiveTab(tabParam);
    }
    const rawRepeaterTab = params.get("repeater_tab");
    if (rawRepeaterTab && /^\d+$/.test(rawRepeaterTab)) {
      setPreferredRepeaterTabId(Number.parseInt(rawRepeaterTab, 10));
    }
    setTabHydrated(true);
  }, []);
  const [rewriteRules, setRewriteRules] = React.useState<ProxyRewriteRule[]>([]);
  const [rulesLoading, setRulesLoading] = React.useState(false);
  const [rulesError, setRulesError] = React.useState<unknown>(null);
  const [rulesRefreshError, setRulesRefreshError] = React.useState<unknown>(null);
  const hasLoadedRulesRef = React.useRef(false);
  const [ruleDrawerOpen, setRuleDrawerOpen] = React.useState(false);
  const [editingRule, setEditingRule] = React.useState<ProxyRewriteRule | null>(null);
  const [enablingCapture, setEnablingCapture] = React.useState(false);

  const [selectedFlows, setSelectedFlows] = React.useState<Set<string>>(() => new Set());
  const [selectedExchangeCache, setSelectedExchangeCache] = React.useState<Record<string, TrafficExchange>>({});
  const [linking, setLinking] = React.useState(false);
  const [comparing, setComparing] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);

  // Hydrate initial filter state + active preset ID from the URL so page
  // reloads and shared links restore the exact view immediately.
  const initialFromUrl = React.useMemo(() => {
    if (typeof window === "undefined") {
      return { filters: DEFAULT_TRAFFIC_FILTER_STATE, presetId: null as number | null };
    }
    return parseTrafficFiltersFromSearch(window.location.search);
  }, []);

  const [host, setHost] = React.useState(initialFromUrl.filters.host); // raw host input
  const [hostQ, setHostQ] = React.useState(initialFromUrl.filters.host); // debounced → server
  const [query, setQuery] = React.useState(initialFromUrl.filters.query); // raw free-text input
  const [queryQ, setQueryQ] = React.useState(initialFromUrl.filters.query); // debounced → server
  const [method, setMethod] = React.useState(initialFromUrl.filters.method);

  // Advanced filters (issue #177): response-body content, path, status class and
  // response-size range. Text inputs are debounced like host/query; the status
  // select applies immediately.
  const [body, setBody] = React.useState(initialFromUrl.filters.body);
  const [bodyQ, setBodyQ] = React.useState(initialFromUrl.filters.body);
  const [path, setPath] = React.useState(initialFromUrl.filters.path);
  const [pathQ, setPathQ] = React.useState(initialFromUrl.filters.path);
  const [statusFilter, setStatusFilter] = React.useState(initialFromUrl.filters.status);
  const [respMin, setRespMin] = React.useState(initialFromUrl.filters.respMin);
  const [respMinQ, setRespMinQ] = React.useState(initialFromUrl.filters.respMin);
  const [respMax, setRespMax] = React.useState(initialFromUrl.filters.respMax);
  const [respMaxQ, setRespMaxQ] = React.useState(initialFromUrl.filters.respMax);

  // Structured exclusions, MIME filter, hide-static, and in-scope toggle.
  const [mimeTypes, setMimeTypes] = React.useState<string[]>(initialFromUrl.filters.mimeTypes);
  const [hideStatic, setHideStatic] = React.useState<boolean>(initialFromUrl.filters.hideStatic);
  const [inScope, setInScope] = React.useState<boolean>(initialFromUrl.filters.inScope);
  const [scopeTaskId, setScopeTaskId] = React.useState<string>(initialFromUrl.filters.scopeTaskId);
  const [excludeHosts, setExcludeHosts] = React.useState<string[]>(initialFromUrl.filters.excludeHosts);
  const [excludePaths, setExcludePaths] = React.useState<string[]>(initialFromUrl.filters.excludePaths);
  const [excludeStatus, setExcludeStatus] = React.useState<string[]>(initialFromUrl.filters.excludeStatus);
  const [excludeMimes, setExcludeMimes] = React.useState<string[]>(initialFromUrl.filters.excludeMimes);

  // Server-persisted presets and live tasks for optional task-scope selection.
  const [presets, setPresets] = React.useState<TrafficFilterPreset[]>([]);
  const [activePresetId, setActivePresetId] = React.useState<number | null>(initialFromUrl.presetId);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const urlPresetAutoAppliedRef = React.useRef(false);

  const [sort, setSort] = useStoredSortPreference<SortField>(SORT_STORAGE_KEY, SORT_FIELDS, "ts", "desc");

  const [traffic, setTraffic] = React.useState<TrafficResp | null>(null);
  const [trafficError, setTrafficError] = React.useState<unknown>(null);
  const [trafficRefreshError, setTrafficRefreshError] = React.useState<unknown>(null);
  const [hostsError, setHostsError] = React.useState<unknown>(null);
  const [trafficRefreshing, setTrafficRefreshing] = React.useState(false);
  const hasLoadedTrafficRef = React.useRef(false);
  const [selected, setSelected] = React.useState<TrafficExchange | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState<unknown>(null);
  const detailReqSeqRef = React.useRef(0);
  const [exportingHar, setExportingHar] = React.useState(false);

  const [hosts, setHosts] = React.useState<TrafficHost[]>([]); // target picker
  const [selectedHosts, setSelectedHosts] = React.useState<string[]>([]); // checked in picker
  const [pickerOpen, setPickerOpen] = React.useState(false);
  const [hostCountSortDirection, setHostCountSortDirection] = React.useState<HostCountSortDirection>("desc");

  const [deleteMode, setDeleteMode] = React.useState<TrafficDeleteMode | null>(null); // null = dialog closed
  const [deleteError, setDeleteError] = React.useState<string | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0); // manual refetch trigger

  // Debounce text filters so we don't refetch on every keystroke.
  React.useEffect(() => {
    const t = setTimeout(() => setHostQ(host.trim()), 300);
    return () => clearTimeout(t);
  }, [host]);
  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);
  React.useEffect(() => {
    const t = setTimeout(() => setBodyQ(body.trim()), 300);
    return () => clearTimeout(t);
  }, [body]);
  React.useEffect(() => {
    const t = setTimeout(() => setPathQ(path.trim()), 300);
    return () => clearTimeout(t);
  }, [path]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMinQ(respMin.trim()), 300);
    return () => clearTimeout(t);
  }, [respMin]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMaxQ(respMax.trim()), 300);
    return () => clearTimeout(t);
  }, [respMax]);

  const currentFilterState = React.useMemo<TrafficFilterState>(
    () => ({
      host: hostQ,
      method,
      query: queryQ,
      body: bodyQ,
      path: pathQ,
      status: statusFilter,
      respMin: respMinQ,
      respMax: respMaxQ,
      mimeTypes,
      hideStatic,
      inScope,
      scopeTaskId,
      excludeHosts,
      excludePaths,
      excludeStatus,
      excludeMimes,
    }),
    [
      hostQ,
      method,
      queryQ,
      bodyQ,
      pathQ,
      statusFilter,
      respMinQ,
      respMaxQ,
      mimeTypes,
      hideStatic,
      inScope,
      scopeTaskId,
      excludeHosts,
      excludePaths,
      excludeStatus,
      excludeMimes,
    ],
  );

  const activePreset = React.useMemo(
    () => (activePresetId ? (presets.find((p) => p.id === activePresetId) ?? null) : null),
    [presets, activePresetId],
  );
  const exclusionChips = React.useMemo(() => buildExclusionChips(currentFilterState), [currentFilterState]);
  const hasAnyFilter = hasAnyTrafficFilter(currentFilterState) || activePresetId !== null;

  const applyFilterState = React.useCallback((next: TrafficFilterState, presetId: number | null) => {
    setHost(next.host);
    setHostQ(next.host);
    setMethod(next.method);
    setQuery(next.query);
    setQueryQ(next.query);
    setBody(next.body);
    setBodyQ(next.body);
    setPath(next.path);
    setPathQ(next.path);
    setStatusFilter(next.status);
    setRespMin(next.respMin);
    setRespMinQ(next.respMin);
    setRespMax(next.respMax);
    setRespMaxQ(next.respMax);
    setMimeTypes(next.mimeTypes);
    setHideStatic(next.hideStatic);
    setInScope(next.inScope);
    setScopeTaskId(next.scopeTaskId);
    setExcludeHosts(next.excludeHosts);
    setExcludePaths(next.excludePaths);
    setExcludeStatus(next.excludeStatus);
    setExcludeMimes(next.excludeMimes);
    setActivePresetId(presetId);
  }, []);

  const resetAllFilters = React.useCallback(() => {
    applyFilterState(DEFAULT_TRAFFIC_FILTER_STATE, null);
  }, [applyFilterState]);

  // Load saved presets and live tasks on mount.
  React.useEffect(() => {
    let alive = true;
    api
      .trafficPresets()
      .then((r) => {
        if (!alive) return;
        setPresets(r.presets);
        if (!urlPresetAutoAppliedRef.current && initialFromUrl.presetId) {
          urlPresetAutoAppliedRef.current = true;
          const found = r.presets.find((p) => p.id === initialFromUrl.presetId);
          if (!found) {
            // Scrub deleted or inaccessible preset IDs from the address bar.
            setActivePresetId(null);
          } else if (!hasAnyTrafficFilter(initialFromUrl.filters)) {
            applyFilterState(filterConfigToState(found.filters), found.id);
          } else if (!initialFromUrl.filters.query && !initialFromUrl.filters.body) {
            const presetQ = (found.filters.q ?? "").trim();
            const presetBody = (found.filters.body ?? "").trim();
            if (presetQ) {
              setQuery(presetQ);
              setQueryQ(presetQ);
            }
            if (presetBody) {
              setBody(presetBody);
              setBodyQ(presetBody);
            }
          }
        }
      })
      .catch(() => {
        // Preset bar degrades gracefully if presets fail to load.
      });
    api
      .tasks()
      .then((r) => {
        if (alive) setTasks(r.tasks);
      })
      .catch(() => {
        // Optional task-scope selector degrades gracefully.
      });
    return () => {
      alive = false;
    };
  }, [applyFilterState, initialFromUrl]);

  // Mirror active filters, exclusions, toggles, tab, and preset selection to URL
  // query parameters via replaceState (no history spam).
  React.useEffect(() => {
    if (typeof window === "undefined" || !tabHydrated) return;
    const nextUrl = buildTrafficPageUrl(window.location.pathname, currentFilterState, activePresetId, {
      tab: activeTab,
      hash: window.location.hash,
    });
    const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (nextUrl !== currentUrl) {
      window.history.replaceState(null, "", nextUrl);
    }
  }, [currentFilterState, activePresetId, activeTab, tabHydrated]);

  const handleApplyPreset = React.useCallback(
    (preset: TrafficFilterPreset) => {
      applyFilterState(filterConfigToState(preset.filters), preset.id);
      toast.success(`已应用预设「${preset.name}」`);
    },
    [applyFilterState],
  );

  const handleSavePreset = React.useCallback(
    async (input: {
      name: string;
      description: string;
      visibility: TrafficFilterPresetVisibility;
      overwriteId?: number;
    }) => {
      const filtersPayload = stateToFilterConfig({
        ...currentFilterState,
        host: host.trim(),
        query: query.trim(),
        body: body.trim(),
        path: path.trim(),
        respMin: respMin.trim(),
        respMax: respMax.trim(),
      });
      try {
        if (input.overwriteId) {
          const updated = await api.updateTrafficPreset(input.overwriteId, {
            name: input.name,
            description: input.description,
            visibility: input.visibility,
            filters: filtersPayload,
          });
          setPresets((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
          setActivePresetId(updated.id);
          toast.success(`已更新预设「${updated.name}」`);
        } else {
          const created = await api.createTrafficPreset({
            name: input.name,
            description: input.description,
            visibility: input.visibility,
            filters: filtersPayload,
          });
          setPresets((prev) => [...prev, created]);
          setActivePresetId(created.id);
          toast.success(`已保存预设「${created.name}」`);
        }
      } catch (e) {
        toast.error(`保存预设失败：${(e as Error).message}`);
        throw e;
      }
    },
    [currentFilterState, host, query, body, path, respMin, respMax],
  );

  const handleRenamePreset = React.useCallback(async (preset: TrafficFilterPreset, nextName: string) => {
    try {
      const updated = await api.updateTrafficPreset(preset.id, { name: nextName });
      setPresets((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
      toast.success(`已重命名为「${updated.name}」`);
    } catch (e) {
      toast.error(`重命名失败：${(e as Error).message}`);
      throw e;
    }
  }, []);

  const handleDuplicatePreset = React.useCallback(
    async (preset: TrafficFilterPreset) => {
      const existingNames = new Set(presets.map((p) => p.name.toLowerCase()));
      let candidate = `${preset.name} (副本)`;
      for (let i = 2; existingNames.has(candidate.toLowerCase()); i += 1) {
        candidate = `${preset.name} (副本 ${i})`;
      }
      try {
        const created = await api.createTrafficPreset({
          name: candidate,
          description: preset.description,
          visibility: "private",
          filters: preset.filters,
        });
        setPresets((prev) => [...prev, created]);
        applyFilterState(filterConfigToState(created.filters), created.id);
        toast.success(`已复制预设为「${created.name}」`);
      } catch (e) {
        toast.error(`复制预设失败：${(e as Error).message}`);
      }
    },
    [presets, applyFilterState],
  );

  const handleDeletePreset = React.useCallback(
    async (preset: TrafficFilterPreset) => {
      try {
        await api.deleteTrafficPreset(preset.id);
        setPresets((prev) => prev.filter((p) => p.id !== preset.id));
        const liveState: TrafficFilterState = {
          ...currentFilterState,
          host: host.trim(),
          query: query.trim(),
          body: body.trim(),
          path: path.trim(),
          respMin: respMin.trim(),
          respMax: respMax.trim(),
        };
        const next = clearDeletedPresetFromState(liveState, activePresetId, preset);
        if (next.presetId !== activePresetId || next.filters !== liveState) {
          applyFilterState(next.filters, next.presetId);
        }
        toast.success(`已删除预设「${preset.name}」`);
      } catch (e) {
        toast.error(`删除预设失败：${(e as Error).message}`);
      }
    },
    [activePresetId, applyFilterState, body, currentFilterState, host, path, query, respMax, respMin],
  );

  const handleToggleMimeType = React.useCallback((mime: string) => {
    setMimeTypes((prev) => {
      const lower = mime.toLowerCase();
      return prev.some((m) => m.toLowerCase() === lower)
        ? prev.filter((m) => m.toLowerCase() !== lower)
        : normalizeTokenList([...prev, mime]);
    });
  }, []);

  const handleAddExclusion = React.useCallback((kind: "host" | "path" | "status" | "mime", value: string) => {
    const trimmed = value.trim();
    if (!trimmed) return;
    if (kind === "host") setExcludeHosts((prev) => normalizeTokenList([...prev, trimmed]));
    else if (kind === "path") setExcludePaths((prev) => normalizeTokenList([...prev, trimmed]));
    else if (kind === "status") setExcludeStatus((prev) => normalizeTokenList([...prev, trimmed.toLowerCase()]));
    else setExcludeMimes((prev) => normalizeTokenList([...prev, trimmed.toLowerCase()]));
  }, []);

  const handleRemoveExclusion = React.useCallback((kind: "host" | "path" | "status" | "mime", value: string) => {
    const lower = value.toLowerCase();
    if (kind === "host") setExcludeHosts((prev) => prev.filter((x) => x.toLowerCase() !== lower));
    else if (kind === "path") setExcludePaths((prev) => prev.filter((x) => x.toLowerCase() !== lower));
    else if (kind === "status") setExcludeStatus((prev) => prev.filter((x) => x.toLowerCase() !== lower));
    else setExcludeMimes((prev) => prev.filter((x) => x.toLowerCase() !== lower));
  }, []);

  // Any filter/size/sort change resets to the first page.
  // biome-ignore lint/correctness/useExhaustiveDependencies: these values intentionally trigger a page reset.
  React.useEffect(() => {
    setPage(0);
  }, [
    hostQ,
    queryQ,
    method,
    size,
    bodyQ,
    pathQ,
    statusFilter,
    respMinQ,
    respMaxQ,
    mimeTypes,
    hideStatic,
    inScope,
    scopeTaskId,
    excludeHosts,
    excludePaths,
    excludeStatus,
    excludeMimes,
    sort,
  ]);

  // Load the current page. Auto-refresh only on page 0 (newest) so paging back
  // through history isn't yanked out from under the user.
  const loadTraffic = React.useCallback(
    async (ctx: VisibilityPollContext) => {
      setTrafficRefreshing(true);
      try {
        const [trafficResult, hostsResult] = await Promise.allSettled([
          api.traffic(page, size, hostQ, method, queryQ, {
            body: bodyQ,
            path: pathQ,
            status: statusFilter,
            respMin: respMinQ,
            respMax: respMaxQ,
            mimeTypes,
            hideStatic,
            inScope,
            scopeTaskId,
            excludeHosts,
            excludePaths,
            excludeStatus,
            excludeMimes,
            sort: sort.field,
            order: sort.direction,
          }),
          api.trafficHosts(),
        ]);
        if (!ctx.isCurrent()) return;
        const outcome = resolveTrafficPollOutcome({
          hasLoadedTraffic: hasLoadedTrafficRef.current,
          currentTraffic: null,
          currentHosts: [],
          trafficResult,
          hostsResult,
        });
        if (trafficResult.status === "fulfilled") {
          hasLoadedTrafficRef.current = true;
          setTraffic(trafficResult.value);
        }
        setTrafficError(outcome.trafficError);
        setTrafficRefreshError(outcome.trafficRefreshError);
        if (hostsResult.status === "fulfilled") {
          setHosts(hostsResult.value.hosts ?? []);
        }
        setHostsError(outcome.hostsError);
      } finally {
        if (ctx.isCurrent()) {
          setTrafficRefreshing(false);
        }
      }
    },
    [
      page,
      size,
      hostQ,
      method,
      queryQ,
      bodyQ,
      pathQ,
      statusFilter,
      respMinQ,
      respMaxQ,
      mimeTypes,
      hideStatic,
      inScope,
      scopeTaskId,
      excludeHosts,
      excludePaths,
      excludeStatus,
      excludeMimes,
      sort,
    ],
  );

  const trafficPollResetKey = React.useMemo(
    () =>
      JSON.stringify([
        page,
        size,
        hostQ,
        method,
        queryQ,
        bodyQ,
        pathQ,
        statusFilter,
        respMinQ,
        respMaxQ,
        mimeTypes,
        hideStatic,
        inScope,
        scopeTaskId,
        excludeHosts,
        excludePaths,
        excludeStatus,
        excludeMimes,
        sort.field,
        sort.direction,
        reloadTick,
      ]),
    [
      page,
      size,
      hostQ,
      method,
      queryQ,
      bodyQ,
      pathQ,
      statusFilter,
      respMinQ,
      respMaxQ,
      mimeTypes,
      hideStatic,
      inScope,
      scopeTaskId,
      excludeHosts,
      excludePaths,
      excludeStatus,
      excludeMimes,
      sort.field,
      sort.direction,
      reloadTick,
    ],
  );

  const { refresh: refreshTraffic } = useVisibilityPoll(loadTraffic, {
    intervalMs: 5_000,
    enabled: page === 0,
    immediate: true,
    resetKey: trafficPollResetKey,
  });

  // Delete traffic for the current host filter (substring) or the checked
  // hosts (exact batch), then refetch.
  const allSelected = hosts.length > 0 && hosts.every((h) => selectedHosts.includes(h.host));
  const sortedHosts = React.useMemo(
    () =>
      [...hosts].sort((a, b) => {
        const countOrder = hostCountSortDirection === "asc" ? a.count - b.count : b.count - a.count;
        return countOrder || a.host.localeCompare(b.host);
      }),
    [hosts, hostCountSortDirection],
  );

  // "清空" for the unfiltered purge, "删除" for the host-scoped ones — the dialog's
  // title and its confirm button both follow from which is in play.
  const deleteVerb = deleteMode === "all" ? "清空" : "删除";
  const deleteTitle = deleteMode
    ? {
        all: "清空全部流量记录？",
        selected: `删除选中的 ${selectedHosts.length} 个目标的全部流量？`,
        filter: "删除该目标的全部流量？",
      }[deleteMode]
    : "";

  const openDeleteDialog = (mode: TrafficDeleteMode) => {
    setDeleteError(null);
    setDeleteMode(mode);
  };

  const closeDeleteDialog = () => {
    setDeleteMode(null);
    setDeleteError(null);
  };

  // `reclaimed` only comes back from the full purge; the host-scoped deletions
  // report the row count alone.
  const requestDelete = (mode: TrafficDeleteMode): Promise<{ deleted: number; reclaimed?: number }> => {
    if (mode === "all") return api.trafficDeleteAll();
    if (mode === "selected") return api.trafficDeleteHosts(selectedHosts);
    return api.trafficDeleteHost(hostQ);
  };

  const confirmDelete = () => {
    if (!deleteMode) return;
    if (!canExecuteTrafficDelete(deleteMode, trafficPerms)) return;
    setDeleting(true);
    setDeleteError(null);
    const mode = deleteMode;
    requestDelete(mode)
      .then((r) => {
        setDeleteError(null);
        setDeleteMode(null);
        setSelected(null);
        setDetail(null);
        setDetailError(null);
        if (mode !== "filter") {
          setSelectedHosts([]);
          setPickerOpen(false);
        }
        toast.success(
          formatTrafficDeleteSuccess(mode, r, (bytes) => formatBytes(bytes, { maxUnit: "GB", zeroFallback: "0 B" })),
        );
        setPage(0);
        setReloadTick((t) => t + 1);
      })
      .catch((e) => {
        // Keep the confirmation open so the user can retry a failed deletion.
        const formatted = formatTrafficDeleteError(mode, e, formatApiError);
        setDeleteError(formatted.detail);
        toast.error(formatted.toastMessage);
      })
      .finally(() => setDeleting(false));
  };

  const fetchExchangeDetail = React.useCallback((exchangeId: string, preserveError: boolean) => {
    const seq = ++detailReqSeqRef.current;
    setDetailLoading(true);
    if (!preserveError) {
      setDetail(null);
      setDetailError(null);
    }
    api
      .trafficExchange(exchangeId)
      .then((d) => {
        if (detailReqSeqRef.current !== seq) return;
        setDetail(d);
        setDetailError(null);
      })
      .catch((err) => {
        if (detailReqSeqRef.current !== seq) return;
        setDetail(null);
        setDetailError(err);
      })
      .finally(() => {
        if (detailReqSeqRef.current === seq) setDetailLoading(false);
      });
  }, []);

  // Lazy-load the raw request/response for the selected exchange.
  React.useEffect(() => {
    if (!selected) {
      detailReqSeqRef.current += 1;
      setDetail(null);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }
    fetchExchangeDetail(selected.id, false);
    return () => {
      detailReqSeqRef.current += 1;
    };
  }, [selected, fetchExchangeDetail]);

  const handleExportHar = async (ids: string[]) => {
    if (ids.length === 0 || exportingHar) return;
    setExportingHar(true);
    try {
      await executeHarExport(ids, {
        exportHar: api.trafficExportHar,
        onSuccess: (message) => toast.success(message),
        onError: (message) => toast.error(message),
      });
    } finally {
      setExportingHar(false);
    }
  };

  const handleSendExchangeToRepeater = async (exchange: TrafficExchange) => {
    if (!canUseRepeater || sendingToRepeater) return;
    setSendingToRepeater(true);
    try {
      const res = await api.createTrafficRepeaterFromTraffic(exchange.id);
      setPreferredRepeaterTabId(res.tab.id);
      setRepeaterReloadSignal((n) => n + 1);
      setSelected(null);
      setActiveTab("repeater");
      if (res.truncated) {
        toast.warning("已发送到重放器（超大请求正文已截断）");
      } else {
        toast.success(`已发送到重放器：${res.tab.name}`);
      }
    } catch (err) {
      toast.error(`发送到重放器失败：${formatApiError(err)}`);
    } finally {
      setSendingToRepeater(false);
    }
  };

  const loadRewriteRules = React.useCallback(async () => {
    setRulesLoading(true);
    try {
      const resp = await api.trafficRewriteRules();
      hasLoadedRulesRef.current = true;
      setRewriteRules(resp.rules);
      setRulesError(null);
      setRulesRefreshError(null);
    } catch (err) {
      const next = resolveRewriteRulesError(hasLoadedRulesRef.current, err);
      setRulesError(next.error);
      setRulesRefreshError(next.refreshError);
    } finally {
      setRulesLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadRewriteRules();
  }, [loadRewriteRules]);

  const handleEnableCapture = async () => {
    setEnablingCapture(true);
    try {
      await api.setSettings({ traffic_capture: true });
      toast.success("已开启流量捕获，替换规则立即生效");
      setReloadTick((t) => t + 1);
      await loadRewriteRules();
    } catch (e) {
      toast.error(`开启失败：${formatApiError(e)}`);
    } finally {
      setEnablingCapture(false);
    }
  };

  // Toggle direction when re-clicking the active column, else sort the new column
  // newest/largest-first.
  const toggleSort = (field: SortField) =>
    setSort((prev) =>
      prev.field === field
        ? { field, direction: prev.direction === "asc" ? "desc" : "asc" }
        : { field, direction: "desc" },
    );

  const exchanges = React.useMemo(() => traffic?.exchanges ?? [], [traffic]);
  const total = traffic?.total ?? exchanges.length;
  const pageCount = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + exchanges.length;
  const headerState = getTrafficHeaderState(traffic, trafficError);
  const staleBannerError = trafficRefreshError ?? hostsError;
  let headerBadgeClass = "border-transparent bg-muted text-muted-foreground";
  if (headerState.kind === "enabled") {
    headerBadgeClass = "border-status-success-border bg-status-success text-status-success-foreground";
  } else if (headerState.kind === "error") {
    headerBadgeClass = "border-destructive/30 bg-destructive/10 text-destructive";
  }
  let headerBadgeIcon = <RadioTowerIcon className="size-3.5" />;
  if (headerState.kind === "error") {
    headerBadgeIcon = <AlertCircleIcon className="size-3.5" />;
  } else if (headerState.kind === "loading") {
    headerBadgeIcon = <Loader2Icon className="size-3.5 animate-spin" />;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">流量</h1>
          <p className="text-muted-foreground text-sm">全局录制代理 · 所有 HTTP 往来</p>
        </div>
        <div className="flex items-center gap-4 text-sm">
          <span
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium",
              headerBadgeClass,
            )}
          >
            {headerBadgeIcon}
            {headerState.label}
          </span>
          {traffic?.proxy && <span className="font-mono text-xs text-muted-foreground">{traffic.proxy}</span>}
          <span className="text-xs text-muted-foreground">
            {headerState.kind === "enabled" || headerState.kind === "disabled" ? (
              <>
                共 <span className="tabular-nums">{headerState.count}</span> 条
              </>
            ) : (
              headerState.countText
            )}
          </span>
        </div>
      </div>

      {/* Segmented Tabs + Primary Action (matching Stitch design) */}
      <Tabs
        value={activeTab}
        onValueChange={(next) => {
          if (next === "captured" || next === "rules" || next === "repeater") setActiveTab(next);
        }}
        className="flex min-h-0 flex-1 flex-col gap-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList aria-label="流量工作区视图切换" className="h-auto rounded-lg border bg-muted/60 p-1">
            <TabsTrigger
              value="captured"
              className="flex-none rounded-md border-0 px-3.5 py-1.5 text-xs font-medium text-muted-foreground shadow-none hover:text-foreground data-active:bg-background data-active:text-foreground data-active:shadow-xs dark:data-active:bg-background"
            >
              捕获流量
            </TabsTrigger>
            <TabsTrigger
              value="rules"
              className="flex-none gap-1.5 rounded-md border-0 px-3.5 py-1.5 text-xs font-medium text-muted-foreground shadow-none hover:text-foreground data-active:bg-background data-active:text-foreground data-active:shadow-xs dark:data-active:bg-background"
            >
              替换规则
              {rewriteRules.length > 0 ? (
                <span className="rounded-full bg-muted px-1.5 py-0.2 font-mono text-[10px] text-muted-foreground tabular-nums">
                  {rewriteRules.length}
                </span>
              ) : null}
            </TabsTrigger>
            <TabsTrigger
              value="repeater"
              data-testid="traffic-tab-repeater"
              className="flex-none gap-1.5 rounded-md border-0 px-3.5 py-1.5 text-xs font-medium text-muted-foreground shadow-none hover:text-foreground data-active:bg-background data-active:text-foreground data-active:shadow-xs dark:data-active:bg-background"
            >
              重放器
            </TabsTrigger>
          </TabsList>

          {activeTab === "rules" ? (
            canManageRewriteRules ? (
              <Button
                size="sm"
                onClick={() => {
                  setEditingRule(null);
                  setRuleDrawerOpen(true);
                }}
              >
                <PlusIcon className="size-3.5" />
                新建规则
              </Button>
            ) : (
              <Badge variant="outline" className="text-muted-foreground text-xs font-normal">
                只读视图
              </Badge>
            )
          ) : null}
        </div>

        <TabsContent value="repeater" className="flex min-h-0 flex-1 flex-col gap-4 data-[state=inactive]:hidden">
          <TrafficRepeaterPanel
            canWrite={canUseRepeater}
            roleLabel={currentUser.role}
            preferredTabId={preferredRepeaterTabId}
            onPreferredTabConsumed={() => setPreferredRepeaterTabId(null)}
            reloadSignal={repeaterReloadSignal}
            onTrafficRecorded={() => setReloadTick((n) => n + 1)}
          />
        </TabsContent>

        <TabsContent value="rules" className="flex min-h-0 flex-1 flex-col gap-4 data-[state=inactive]:hidden">
          <MatchReplaceRulesPanel
            rules={rewriteRules}
            loading={rulesLoading}
            error={rulesError}
            refreshError={rulesRefreshError}
            canManage={canManageRewriteRules}
            canEnableCapture={canWriteSettings}
            roleLabel={currentUser.role}
            trafficCaptureEnabled={Boolean(traffic?.enabled)}
            enablingCapture={enablingCapture}
            onEnableCapture={() => void handleEnableCapture()}
            drawerOpen={ruleDrawerOpen}
            onDrawerOpenChange={setRuleDrawerOpen}
            editingRule={editingRule}
            onEditRule={(rule) => {
              setEditingRule(rule);
              setRuleDrawerOpen(true);
            }}
            onReload={loadRewriteRules}
          />
        </TabsContent>

        <TabsContent value="captured" className="flex min-h-0 flex-1 flex-col gap-4 data-[state=inactive]:hidden">
          {showTrafficPermissionNotice ? (
            <PermissionNotice
              variant="banner"
              description={
                !canDeleteTraffic
                  ? `当前角色为${formatRoleLabel(currentUser.role)}，流量删除与筛选预设管理为只读，筛选、检索与 HAR 导出仍可正常使用；如需删除流量请联系运维或管理员。`
                  : `当前角色为${formatRoleLabel(currentUser.role)}，可按目标删除流量，但「清空全部」仅限管理员操作。`
              }
            />
          ) : null}

          {/* Toolbar */}
          <div className="flex flex-wrap items-center gap-2">
            {canDeleteTraffic ? (
              <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
                <PopoverTrigger asChild>
                  <Button variant="outline" size="sm" className="h-8">
                    <ListChecksIcon className="size-3.5" />
                    {selectedHosts.length > 0 ? `选择目标（${selectedHosts.length}）` : "选择目标…"}
                  </Button>
                </PopoverTrigger>
                <PopoverContent
                  className="w-[calc(100vw-2rem)] p-0 data-open:animate-none data-closed:animate-none sm:w-80"
                  align="start"
                  collisionPadding={16}
                >
                  <div className="flex items-center justify-between border-b px-3 py-2">
                    <span className="text-xs font-medium text-muted-foreground">按目标批量删除</span>
                    <div className="flex items-center gap-1">
                      {hosts.length > 0 && (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              onClick={() =>
                                setHostCountSortDirection((current) => (current === "desc" ? "asc" : "desc"))
                              }
                              aria-label={
                                hostCountSortDirection === "desc"
                                  ? "数据包数量当前倒序，点击切换为正序"
                                  : "数据包数量当前正序，点击切换为倒序"
                              }
                            >
                              {hostCountSortDirection === "desc" ? (
                                <ArrowDownWideNarrowIcon />
                              ) : (
                                <ArrowUpNarrowWideIcon />
                              )}
                            </Button>
                          </TooltipTrigger>
                          <TooltipContent>
                            按数据包数量{hostCountSortDirection === "desc" ? "倒序" : "正序"}
                          </TooltipContent>
                        </Tooltip>
                      )}
                      {hosts.length > 0 && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-6 px-2 text-xs"
                          onClick={() => setSelectedHosts(allSelected ? [] : hosts.map((h) => h.host))}
                        >
                          {allSelected ? "取消全选" : "全选"}
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="max-h-64 overflow-y-auto">
                    {hosts.length === 0 ? (
                      hostsError !== null ? (
                        <div className="flex flex-col items-center gap-2 px-3 py-5 text-center text-xs text-destructive">
                          <span>{formatApiError(hostsError, "目标列表加载失败")}</span>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            disabled={trafficRefreshing}
                            onClick={() => void refreshTraffic()}
                          >
                            重试
                          </Button>
                        </div>
                      ) : (
                        <div className="px-3 py-6 text-center text-xs text-muted-foreground">暂无流量记录</div>
                      )
                    ) : (
                      sortedHosts.map((h, index) => (
                        <label
                          key={h.host}
                          htmlFor={`traffic-host-${index}`}
                          className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs hover:bg-accent"
                        >
                          <Checkbox
                            id={`traffic-host-${index}`}
                            checked={selectedHosts.includes(h.host)}
                            onCheckedChange={() =>
                              setSelectedHosts((prev) =>
                                prev.includes(h.host) ? prev.filter((x) => x !== h.host) : [...prev, h.host],
                              )
                            }
                          />
                          <span className="truncate font-mono">{h.host}</span>
                          <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">{h.count}</span>
                        </label>
                      ))
                    )}
                  </div>
                  <div className="border-t p-2">
                    <Button
                      variant="destructive"
                      size="sm"
                      className="w-full"
                      disabled={selectedHosts.length === 0}
                      onClick={() => {
                        openDeleteDialog("selected");
                        setPickerOpen(false);
                      }}
                    >
                      删除选中（{selectedHosts.length}）
                    </Button>
                  </div>
                </PopoverContent>
              </Popover>
            ) : null}
            <div className="relative w-48">
              <Input
                aria-label="按 Host 筛选"
                placeholder="host…"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                className="h-8"
              />
            </div>
            {canDeleteTraffic ? (
              <Button
                variant="destructive"
                size="sm"
                className="h-8"
                disabled={!hostQ || deleting}
                title={hostQ ? undefined : "先在左侧选择目标或输入 host"}
                onClick={() => openDeleteDialog("filter")}
              >
                <Trash2Icon className="size-3.5" />
                删除该目标
              </Button>
            ) : null}
            {/* Outline rather than a second destructive button: this one ignores every
            filter, so it must not look one mis-click away from "删除该目标". */}
            {canDeleteAllTraffic ? (
              <Button
                variant="outline"
                size="sm"
                className="h-8 text-destructive hover:bg-destructive/10 hover:text-destructive"
                disabled={!traffic?.count || deleting}
                title={traffic?.count ? "删除全部流量并压实存储" : "当前没有流量记录"}
                onClick={() => openDeleteDialog("all")}
              >
                <EraserIcon className="size-3.5" />
                清空全部
              </Button>
            ) : null}
            <div className="relative max-w-sm flex-1">
              <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                aria-label="搜索全部流量（URL / 方法 / 类型 / 状态码）"
                placeholder="搜索全部（URL / 方法 / 类型 / 状态码…）"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="h-8 pl-8"
              />
            </div>
            <Select value={method} onValueChange={setMethod}>
              <SelectTrigger size="sm" aria-label="按 HTTP 方法筛选" className="w-32">
                <SelectValue placeholder="方法" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部方法</SelectItem>
                {METHODS.map((m) => (
                  <SelectItem key={m} value={m}>
                    {m}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <CompactPagination
              page={page}
              pageCount={pageCount}
              rangeStart={rangeStart}
              rangeEnd={rangeEnd}
              total={total}
              onPageChange={setPage}
              pageSize={size}
              pageSizes={PAGE_SIZES}
              onPageSizeChange={setSize}
            />
          </div>

          {/* Preset & Scope strip */}
          <TrafficFilterStrip
            filters={{ ...currentFilterState, query: query.trim(), body: body.trim() }}
            presets={presets}
            activePreset={activePreset}
            currentUserId={currentUser.id}
            currentUserRole={currentUser.role}
            canWritePresets={canWritePresets}
            tasks={tasks}
            onApplyPreset={handleApplyPreset}
            onClearPresetSelection={() => setActivePresetId(null)}
            onSavePreset={handleSavePreset}
            onRenamePreset={handleRenamePreset}
            onDuplicatePreset={handleDuplicatePreset}
            onDeletePreset={handleDeletePreset}
            onToggleInScope={() => setInScope((prev) => !prev)}
            onScopeTaskChange={setScopeTaskId}
            onToggleHideStatic={() => setHideStatic((prev) => !prev)}
            onToggleMimeType={handleToggleMimeType}
            onClearMimeTypes={() => setMimeTypes([])}
            onAddExclusion={handleAddExclusion}
            onRemoveExclusion={handleRemoveExclusion}
          />

          {/* Advanced filters (issue #177) + active exclusion chips */}
          <div className="space-y-2.5 rounded-xl border bg-muted/30 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="shrink-0 pl-0.5 text-xs font-medium text-muted-foreground">高级筛选</span>
              <div className="relative min-w-[200px] flex-1">
                <Input
                  aria-label="按响应内容关键词筛选"
                  placeholder="响应内容（正文关键词，≥3字）"
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  className="h-8 bg-background"
                />
              </div>
              <div className="relative w-52">
                <Input
                  aria-label="按请求路径筛选"
                  placeholder="路径（如 /api/user/…）"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  className="h-8 bg-background"
                />
              </div>
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger size="sm" aria-label="按状态码筛选" className="w-28 bg-background">
                  <SelectValue placeholder="状态码" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部状态码</SelectItem>
                  {STATUS_BUCKETS.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <span>响应长度</span>
                <Input
                  type="number"
                  min={0}
                  aria-label="响应最小字节数"
                  placeholder="最小(B)"
                  value={respMin}
                  onChange={(e) => setRespMin(e.target.value)}
                  className="h-8 w-24 bg-background"
                />
                <span>–</span>
                <Input
                  type="number"
                  min={0}
                  aria-label="响应最大字节数"
                  placeholder="最大(B)"
                  value={respMax}
                  onChange={(e) => setRespMax(e.target.value)}
                  className="h-8 w-24 bg-background"
                />
              </div>
            </div>
            {(exclusionChips.length > 0 || hasAnyFilter) && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-2">
                <div className="flex flex-wrap items-center gap-1.5" data-testid="traffic-exclusion-chips">
                  {exclusionChips.map((chip) => (
                    <span
                      key={`${chip.kind}:${chip.value}`}
                      className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 text-xs text-foreground"
                    >
                      <span>{chip.label}</span>
                      <button
                        type="button"
                        aria-label={`移除 ${chip.label}`}
                        className="text-muted-foreground hover:text-foreground"
                        onClick={() => handleRemoveExclusion(chip.kind, chip.value)}
                      >
                        <XIcon className="size-3" />
                      </button>
                    </span>
                  ))}
                </div>
                {hasAnyFilter ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="ml-auto h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                    onClick={resetAllFilters}
                    data-testid="traffic-clear-filters-btn"
                  >
                    <FilterXIcon className="size-3.5" />
                    清除筛选
                  </Button>
                ) : null}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm text-muted-foreground">已选 {selectedFlows.size} 条流量</span>
            {selectedFlows.size === 2 ? (
              <Button
                variant="outline"
                size="sm"
                className="border-primary/50 font-medium text-foreground"
                onClick={() => setComparing(true)}
                data-testid="traffic-compare-btn"
              >
                <ArrowLeftRightIcon className="size-3.5" />
                对比流量
              </Button>
            ) : (
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-flex">
                    <Button variant="outline" size="sm" disabled data-testid="traffic-compare-btn">
                      <ArrowLeftRightIcon className="size-3.5" />
                      对比流量
                    </Button>
                  </span>
                </TooltipTrigger>
                <TooltipContent>请选择恰好 2 条流量进行对比</TooltipContent>
              </Tooltip>
            )}
            <Button variant="outline" size="sm" disabled={selectedFlows.size === 0} onClick={() => setLinking(true)}>
              关联到漏洞
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={selectedFlows.size === 0 || exportingHar}
              onClick={() => void handleExportHar([...selectedFlows])}
            >
              {exportingHar ? <Loader2Icon className="size-3.5 animate-spin" /> : <DownloadIcon className="size-3.5" />}
              导出 HAR
            </Button>
            {selectedFlows.size > 0 ? (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSelectedFlows(new Set());
                  setSelectedExchangeCache({});
                }}
              >
                清空选择
              </Button>
            ) : null}
          </div>
          {traffic !== null && staleBannerError ? (
            <StaleDataBanner
              title={trafficRefreshError ? "流量数据刷新失败" : "目标列表刷新失败"}
              description={`${formatApiError(
                staleBannerError,
                trafficRefreshError ? "暂时无法获取最新流量数据" : "暂时无法获取目标列表",
              )}（当前显示上次获取的数据）`}
              error={staleBannerError}
              onRetry={() => void refreshTraffic()}
              retrying={trafficRefreshing}
            />
          ) : null}

          {/* History table */}
          <div className="flex h-[calc(100vh-15rem)] min-h-0 flex-col">
            {traffic === null && trafficError ? (
              <QueryErrorState
                title="流量数据加载失败"
                error={trafficError}
                onRetry={() => void refreshTraffic()}
                retrying={trafficRefreshing}
                className="flex-1 justify-center bg-card"
              />
            ) : (
              <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
                <div className="min-h-0 flex-1 overflow-auto">
                  <Table>
                    <TableHeader className="sticky top-0 z-10 bg-card">
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            aria-label="选择本页流量"
                            checked={exchanges.length > 0 && exchanges.every((e) => selectedFlows.has(e.id))}
                            onCheckedChange={(checked) => {
                              setSelectedFlows((previous) => {
                                const next = new Set(previous);
                                for (const e of exchanges) {
                                  if (checked === true) next.add(e.id);
                                  else next.delete(e.id);
                                }
                                return next;
                              });
                              if (checked === true) {
                                setSelectedExchangeCache((previous) => {
                                  const next = { ...previous };
                                  for (const e of exchanges) next[e.id] = e;
                                  return next;
                                });
                              }
                            }}
                          />
                        </TableHead>
                        <SortableHead
                          field="ts"
                          label="时间"
                          activeField={sort.field}
                          direction={sort.direction}
                          onSort={toggleSort}
                          className="w-36"
                        />
                        <TableHead className="w-44">host</TableHead>
                        <TableHead className="w-20">方法</TableHead>
                        <TableHead>URL</TableHead>
                        <SortableHead
                          field="status"
                          label="状态码"
                          activeField={sort.field}
                          direction={sort.direction}
                          onSort={toggleSort}
                          className="w-20"
                        />
                        <TableHead className="w-36">content-type</TableHead>
                        <SortableHead
                          field="resp_len"
                          label="响应长度"
                          activeField={sort.field}
                          direction={sort.direction}
                          onSort={toggleSort}
                          align="right"
                          className="w-24 text-right"
                        />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {exchanges.map((e) => (
                        <TableRow key={e.id} className={cn(selected?.id === e.id && "bg-accent hover:bg-accent")}>
                          <TableCell className="relative z-10">
                            <Checkbox
                              aria-label={`选择流量 ${e.id}`}
                              checked={selectedFlows.has(e.id)}
                              onCheckedChange={(checked) => {
                                setSelectedFlows((previous) => {
                                  const next = new Set(previous);
                                  if (checked === true) next.add(e.id);
                                  else next.delete(e.id);
                                  return next;
                                });
                                if (checked === true) {
                                  setSelectedExchangeCache((previous) => ({ ...previous, [e.id]: e }));
                                }
                              }}
                            />
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground tabular-nums">
                            {formatTimestamp(e.ts, { style: "zh-short-sec" })}
                          </TableCell>
                          <TableCell className="font-mono text-xs">{e.host}</TableCell>
                          <TableCell>
                            <MethodBadge method={e.method} />
                          </TableCell>
                          <TableCell className="max-w-0">
                            <TableRowTrigger
                              onClick={() => setSelected(e)}
                              aria-label={`查看流量 ${e.method} ${e.url} 详情`}
                              className="block w-full truncate font-mono text-xs"
                            >
                              {e.url}
                            </TableRowTrigger>
                          </TableCell>
                          <TableCell>
                            <span
                              className={cn("font-mono text-xs font-semibold tabular-nums", httpStatusTone(e.status))}
                            >
                              {e.status}
                            </span>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">{e.content_type}</TableCell>
                          <TableCell className="text-right text-xs tabular-nums">
                            {formatBytes(e.resp_len, { maxUnit: "GB", zeroFallback: "0 B" })}
                          </TableCell>
                        </TableRow>
                      ))}
                      {exchanges.length === 0 && (
                        <TableRow>
                          <TableCell colSpan={8} className="py-12 text-center text-sm text-muted-foreground">
                            {traffic === null ? "加载中…" : "没有匹配的流量。"}
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </div>
              </Card>
            )}
          </div>
        </TabsContent>
      </Tabs>

      {linking ? (
        <LinkTrafficDialog
          trafficIds={[...selectedFlows]}
          onClose={() => setLinking(false)}
          onBound={() => {
            setSelectedFlows(new Set());
            setSelectedExchangeCache({});
          }}
        />
      ) : null}
      {comparing && selectedFlows.size === 2
        ? (() => {
            const [idA, idB] = [...selectedFlows];
            const resolve = (id: string): TrafficExchange =>
              exchanges.find((e) => e.id === id) ??
              selectedExchangeCache[id] ?? {
                id,
                ts: "",
                host: "",
                method: "GET",
                url: id,
                status: 0,
                content_type: "",
                resp_len: 0,
              };
            return (
              <HttpDiffDialog
                mode="traffic"
                open={comparing}
                exchanges={[resolve(idA), resolve(idB)]}
                onClose={() => setComparing(false)}
              />
            );
          })()
        : null}
      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
        <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <div className="flex flex-wrap items-center gap-2 pr-8">
                  <MethodBadge method={selected.method} />
                  <Badge variant="secondary" className={cn("font-mono tabular-nums", httpStatusTone(selected.status))}>
                    {selected.status}
                  </Badge>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {formatTimestamp(selected.ts, { style: "zh-short-sec" })}
                  </span>
                  <div className="ml-auto flex items-center gap-1.5">
                    {canUseRepeater ? (
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={sendingToRepeater}
                        onClick={() => void handleSendExchangeToRepeater(selected)}
                        data-testid="traffic-drawer-send-repeater-btn"
                      >
                        {sendingToRepeater ? (
                          <Loader2Icon className="size-3 animate-spin" />
                        ) : (
                          <Repeat2Icon className="size-3" />
                        )}
                        发送到重放器
                      </Button>
                    ) : null}
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={exportingHar}
                      onClick={() => void handleExportHar([selected.id])}
                    >
                      {exportingHar ? (
                        <Loader2Icon className="size-3 animate-spin" />
                      ) : (
                        <DownloadIcon className="size-3" />
                      )}
                      导出 HAR
                    </Button>
                  </div>
                </div>
                <SheetTitle className="break-all font-mono">{selected.host}</SheetTitle>
                <SheetDescription className="break-all font-mono">{selected.url}</SheetDescription>
              </SheetHeader>
              {detailError ? (
                <div className="flex min-h-0 flex-1 items-center justify-center p-5">
                  <QueryErrorState
                    title="报文加载失败"
                    error={detailError}
                    onRetry={() => fetchExchangeDetail(selected.id, true)}
                    retrying={detailLoading}
                    className="w-full"
                  />
                </div>
              ) : (
                <Tabs defaultValue="request" className="min-h-0 flex-1 gap-0">
                  <TabsList className="mx-5 mt-4 grid w-auto grid-cols-2">
                    <TabsTrigger value="request">请求 Request</TabsTrigger>
                    <TabsTrigger value="response">响应 Response</TabsTrigger>
                  </TabsList>
                  <TabsContent value="request" className="min-h-0 overflow-auto">
                    {detailLoading ? (
                      <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground">
                        <Loader2Icon className="size-3.5 animate-spin" />
                        加载报文…
                      </div>
                    ) : (
                      <HttpCodeBlock
                        raw={requestWithHost(detail?.req ?? "", selected)}
                        kind="request"
                        requestUrl={selected.url}
                        host={selected.host}
                        fetchBlob={api.trafficBlob}
                      />
                    )}
                  </TabsContent>
                  <TabsContent value="response" className="min-h-0 overflow-auto">
                    {detailLoading ? (
                      <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground">
                        <Loader2Icon className="size-3.5 animate-spin" />
                        加载报文…
                      </div>
                    ) : (
                      <HttpCodeBlock raw={detail?.resp ?? ""} kind="response" />
                    )}
                  </TabsContent>
                </Tabs>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={deleteMode !== null}
        onOpenChange={(o) => {
          if (!o) closeDeleteDialog();
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleteMode === "all" && (
                <>
                  将永久删除全部 <span className="font-semibold tabular-nums">{traffic?.count ?? 0}</span>{" "}
                  条流量记录（含请求/响应原文），忽略当前的筛选条件，此操作不可撤销。已绑定到漏洞的流量证据保存在独立的证据库中，不受影响。
                  <br />
                  <span className="text-muted-foreground">
                    清空后会顺带压实存储，把索引占用的磁盘空间还给系统；这期间流量录制会短暂暂停。
                  </span>
                </>
              )}
              {deleteMode === "selected" && (
                <>
                  将永久删除 <span className="font-semibold tabular-nums">{selectedHosts.length}</span> 个目标（
                  <span className="font-mono">
                    {selectedHosts.slice(0, 3).join("、")}
                    {selectedHosts.length > 3 ? "…" : ""}
                  </span>
                  ）的所有流量记录（含请求/响应原文），此操作不可撤销。
                </>
              )}
              {deleteMode === "filter" && (
                <>
                  将永久删除 host 包含 <span className="font-mono font-semibold">{hostQ}</span>{" "}
                  的所有流量记录（含请求/响应原文），此操作不可撤销。
                </>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {deleteError ? (
            <Alert variant="destructive" className="border-destructive/30 bg-destructive/5">
              <AlertCircleIcon />
              <AlertTitle>{deleteVerb}失败</AlertTitle>
              <AlertDescription>{deleteError}</AlertDescription>
            </Alert>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                confirmDelete();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? `${deleteVerb}中…` : `确认${deleteVerb}`}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
