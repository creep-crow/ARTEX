"use client";

import * as React from "react";

import { AlertTriangleIcon, ArrowLeftRightIcon, CheckIcon, CopyIcon, Loader2Icon, WrapTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import {
  buildRedactedUnifiedDiff,
  computeHttpDiff,
  filterDiffRowsWithContext,
  formatSignedByteDelta,
  type HttpDiffRow,
  type HttpDiffSideMeta,
  selectDefaultFindingBindings,
  type WordDiffToken,
} from "@/lib/http-diff";
import { redactRawHttpPacket } from "@/lib/traffic-utils";
import type {
  FindingTrafficBinding,
  FindingTrafficDetail,
  RepeaterHistoryEntry,
  TrafficDetail,
  TrafficEvidenceRole,
  TrafficExchange,
} from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

const ROLE_LABELS: Record<TrafficEvidenceRole, string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};

type DiffTab = "request" | "response";
type DiffViewMode = "split" | "unified";

interface NormalizedPacketSide {
  reqRaw: string;
  respRaw: string;
  reqMeta?: HttpDiffSideMeta;
  respMeta?: HttpDiffSideMeta;
}

interface SideSummary {
  id: string;
  method: string;
  url: string;
  path: string;
  status: number;
  respLen: number;
  roleLabel?: string;
}

export type HttpDiffDialogProps =
  | {
      mode: "traffic";
      open: boolean;
      exchanges: [TrafficExchange, TrafficExchange];
      onClose: () => void;
    }
  | {
      mode: "finding";
      open: boolean;
      findingId: string;
      contextTask?: string;
      bindings: FindingTrafficBinding[];
      onClose: () => void;
    }
  | {
      mode: "repeater";
      open: boolean;
      entries: RepeaterHistoryEntry[];
      initialPair?: [number, number];
      onClose: () => void;
    };

function extractPath(rawUrl: string): string {
  if (!rawUrl) return "/";
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.pathname}${parsed.search}` || "/";
  } catch {
    return rawUrl;
  }
}

function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try {
    host = new URL(exchange.url).host || host;
  } catch {
    // Keep indexed host for relative/legacy URLs.
  }
  const newline = raw.includes("\r\n") ? "\r\n" : "\n";
  const firstLineEnd = raw.indexOf(newline);
  if (firstLineEnd < 0) return `${raw}${newline}Host: ${host}`;
  return `${raw.slice(0, firstLineEnd + newline.length)}Host: ${host}${newline}${raw.slice(firstLineEnd + newline.length)}`;
}

function summarizeExchange(ex: TrafficExchange): SideSummary {
  return {
    id: ex.id,
    method: ex.method,
    url: ex.url,
    path: extractPath(ex.url),
    status: ex.status,
    respLen: ex.resp_len,
  };
}

function summarizeBinding(binding: FindingTrafficBinding): SideSummary {
  return {
    id: binding.id,
    method: binding.snapshot.method,
    url: binding.snapshot.url,
    path: extractPath(binding.snapshot.url),
    status: binding.snapshot.status,
    respLen: binding.snapshot.resp_len,
    roleLabel: ROLE_LABELS[binding.role],
  };
}

function summarizeRepeaterEntry(entry: RepeaterHistoryEntry): SideSummary {
  return {
    id: String(entry.id),
    method: entry.method,
    url: entry.url,
    path: extractPath(entry.url),
    status: entry.status,
    respLen: entry.resp_bytes,
    roleLabel: `#${entry.seq}`,
  };
}

function formatSideCaption(prefix: "A" | "B", summary: SideSummary | null): string {
  if (!summary) return `${prefix} · 未选择`;
  const parts: string[] = [prefix];
  if (summary.roleLabel) parts.push(summary.roleLabel);
  parts.push(`${summary.method} ${summary.path}`);
  parts.push(String(summary.status));
  parts.push(formatBytes(summary.respLen, { maxUnit: "GB", zeroFallback: "0 B" }));
  return parts.join(" · ");
}

function assembleFindingPacket(head: string | undefined, content: string): string {
  const trimmedHead = (head ?? "").trimEnd();
  if (!trimmedHead && !content) return "";
  if (!content) return trimmedHead;
  return `${trimmedHead}\n\n${content}`;
}

function normalizeFindingDetail(detail: FindingTrafficDetail): NormalizedPacketSide {
  return {
    reqRaw: assembleFindingPacket(detail.binding.snapshot.req_head, detail.request.content),
    respRaw: assembleFindingPacket(detail.binding.snapshot.resp_head, detail.response.content),
    reqMeta: {
      binary: detail.request.binary,
      truncated: detail.request.truncated,
      totalBytes: detail.request.total,
    },
    respMeta: {
      binary: detail.response.binary,
      truncated: detail.response.truncated,
      totalBytes: detail.response.total,
    },
  };
}

function normalizeTrafficDetail(detail: TrafficDetail, exchange: TrafficExchange): NormalizedPacketSide {
  return {
    reqRaw: requestWithHost(detail.req ?? "", exchange),
    respRaw: detail.resp ?? "",
  };
}

function statusBadgeTone(status: number): string {
  if (status >= 500) return "text-status-destructive-foreground";
  if (status >= 400) return "text-status-warning-foreground";
  if (status >= 300) return "text-status-info-foreground";
  if (status >= 200) return "text-status-success-foreground";
  return "text-muted-foreground";
}

function WordTokens({ tokens, side }: { tokens: WordDiffToken[]; side: "left" | "right" }) {
  return (
    <>
      {tokens.map((tok, idx) => {
        if (tok.type === "del" && side === "left") {
          return (
            <span
              // biome-ignore lint/suspicious/noArrayIndexKey: token list is positional and immutable per diff computation.
              key={idx}
              className="rounded-[2px] bg-red-200/85 px-0.5 text-red-900 dark:bg-red-900/75 dark:text-red-100"
            >
              {tok.text}
            </span>
          );
        }
        if (tok.type === "add" && side === "right") {
          return (
            <span
              // biome-ignore lint/suspicious/noArrayIndexKey: token list is positional and immutable per diff computation.
              key={idx}
              className="rounded-[2px] bg-green-200/85 px-0.5 text-green-900 dark:bg-green-900/75 dark:text-green-100"
            >
              {tok.text}
            </span>
          );
        }
        return (
          // biome-ignore lint/suspicious/noArrayIndexKey: token list is positional and immutable per diff computation.
          <React.Fragment key={idx}>{tok.text}</React.Fragment>
        );
      })}
    </>
  );
}

function SplitDiffRows({ rows, wrapLines }: { rows: HttpDiffRow[]; wrapLines: boolean }) {
  const preClass = cn(
    "min-w-0 flex-1 px-3 py-0.5 leading-6",
    wrapLines ? "whitespace-pre-wrap break-all" : "whitespace-pre",
  );

  return (
    <div className="min-w-fit py-1.5">
      {rows.map((row, idx) => {
        if (row.kind === "gap") {
          return (
            <div
              // biome-ignore lint/suspicious/noArrayIndexKey: rows are positional outputs of computeHttpDiff.
              key={`gap-${idx}`}
              className="border-y border-border/60 bg-muted/40 py-1 text-center font-sans text-xs text-muted-foreground select-none"
            >
              ··· 已折叠 {row.skippedCount ?? 0} 行未变更内容 ···
            </div>
          );
        }

        let leftBg = "";
        if (row.kind === "del" || row.kind === "mod") {
          leftBg = "bg-red-50/90 dark:bg-red-950/35";
        } else if (row.kind === "add") {
          leftBg = "bg-muted/25";
        }

        let rightBg = "";
        if (row.kind === "add" || row.kind === "mod") {
          rightBg = "bg-green-50/90 dark:bg-green-950/35";
        } else if (row.kind === "del") {
          rightBg = "bg-muted/25";
        }

        return (
          <div
            // biome-ignore lint/suspicious/noArrayIndexKey: rows are positional outputs of computeHttpDiff.
            key={idx}
            className="grid grid-cols-2 divide-x divide-border"
          >
            {/* Left pane (A) */}
            <div className={cn("flex min-w-0", leftBg)}>
              <span className="w-11 shrink-0 border-r border-border/60 bg-muted/30 pr-2.5 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
                {row.leftLine ?? ""}
              </span>
              <pre className={cn(preClass, row.kind === "same" ? "text-muted-foreground" : "text-foreground")}>
                {row.kind === "mod" && row.leftTokens ? (
                  <WordTokens tokens={row.leftTokens} side="left" />
                ) : (
                  (row.leftText ?? "")
                )}
              </pre>
            </div>

            {/* Right pane (B) */}
            <div className={cn("flex min-w-0", rightBg)}>
              <span className="w-11 shrink-0 border-r border-border/60 bg-muted/30 pr-2.5 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
                {row.rightLine ?? ""}
              </span>
              <pre className={cn(preClass, row.kind === "same" ? "text-muted-foreground" : "text-foreground")}>
                {row.kind === "mod" && row.rightTokens ? (
                  <WordTokens tokens={row.rightTokens} side="right" />
                ) : (
                  (row.rightText ?? "")
                )}
              </pre>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function UnifiedDiffRows({ rows, wrapLines }: { rows: HttpDiffRow[]; wrapLines: boolean }) {
  const preClass = cn(
    "min-w-0 flex-1 px-2.5 py-0.5 leading-6",
    wrapLines ? "whitespace-pre-wrap break-all" : "whitespace-pre",
  );

  return (
    <div className="min-w-fit py-1.5">
      {rows.map((row, idx) => {
        if (row.kind === "gap") {
          return (
            <div
              // biome-ignore lint/suspicious/noArrayIndexKey: rows are positional outputs of computeHttpDiff.
              key={`gap-${idx}`}
              className="border-y border-border/60 bg-muted/40 py-1 text-center font-sans text-xs text-muted-foreground select-none"
            >
              ··· 已折叠 {row.skippedCount ?? 0} 行未变更内容 ···
            </div>
          );
        }

        if (row.kind === "mod") {
          return (
            // biome-ignore lint/suspicious/noArrayIndexKey: rows are positional outputs of computeHttpDiff.
            <React.Fragment key={idx}>
              <div className="flex min-w-0 bg-red-50/90 dark:bg-red-950/35">
                <span className="w-10 shrink-0 border-r border-border/50 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
                  {row.leftLine ?? ""}
                </span>
                <span className="w-10 shrink-0 border-r border-border/60 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none" />
                <span className="w-6 shrink-0 text-center leading-6 text-red-700 select-none dark:text-red-400">-</span>
                <pre className={cn(preClass, "text-foreground")}>
                  {row.leftTokens ? <WordTokens tokens={row.leftTokens} side="left" /> : (row.leftText ?? "")}
                </pre>
              </div>
              <div className="flex min-w-0 bg-green-50/90 dark:bg-green-950/35">
                <span className="w-10 shrink-0 border-r border-border/50 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none" />
                <span className="w-10 shrink-0 border-r border-border/60 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
                  {row.rightLine ?? ""}
                </span>
                <span className="w-6 shrink-0 text-center leading-6 text-green-700 select-none dark:text-green-400">
                  +
                </span>
                <pre className={cn(preClass, "text-foreground")}>
                  {row.rightTokens ? <WordTokens tokens={row.rightTokens} side="right" /> : (row.rightText ?? "")}
                </pre>
              </div>
            </React.Fragment>
          );
        }

        const isDel = row.kind === "del";
        const isAdd = row.kind === "add";
        return (
          <div
            // biome-ignore lint/suspicious/noArrayIndexKey: rows are positional outputs of computeHttpDiff.
            key={idx}
            className={cn(
              "flex min-w-0",
              isDel && "bg-red-50/90 dark:bg-red-950/35",
              isAdd && "bg-green-50/90 dark:bg-green-950/35",
            )}
          >
            <span className="w-10 shrink-0 border-r border-border/50 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
              {row.leftLine ?? ""}
            </span>
            <span className="w-10 shrink-0 border-r border-border/60 bg-muted/30 pr-2 text-right text-xs leading-6 text-muted-foreground tabular-nums select-none">
              {row.rightLine ?? ""}
            </span>
            <span
              className={cn(
                "w-6 shrink-0 text-center leading-6 select-none",
                isDel && "text-red-700 dark:text-red-400",
                isAdd && "text-green-700 dark:text-green-400",
                !isDel && !isAdd && "text-muted-foreground",
              )}
            >
              {isDel ? "-" : isAdd ? "+" : " "}
            </span>
            <pre className={cn(preClass, isDel || isAdd ? "text-foreground" : "text-muted-foreground")}>
              {isDel ? (row.leftText ?? "") : (row.rightText ?? row.leftText ?? "")}
            </pre>
          </div>
        );
      })}
    </div>
  );
}

export function HttpDiffDialog(props: HttpDiffDialogProps) {
  const { open, onClose } = props;

  const [tab, setTab] = React.useState<DiffTab>("response");
  const [viewMode, setViewMode] = React.useState<DiffViewMode>("split");
  const [onlyChanges, setOnlyChanges] = React.useState(false);
  const [wrapLines, setWrapLines] = React.useState(false);
  const [formatJson, setFormatJson] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [swappedTraffic, setSwappedTraffic] = React.useState(false);

  // Finding / Repeater mode selected IDs (Side A / Side B)
  const defaultBindingPair = React.useMemo(() => {
    if (props.mode !== "finding") return null;
    return selectDefaultFindingBindings(props.bindings);
  }, [props]);

  const defaultRepeaterPair = React.useMemo<[string, string] | null>(() => {
    if (props.mode !== "repeater" || props.entries.length < 2) return null;
    if (props.initialPair) {
      return [String(props.initialPair[0]), String(props.initialPair[1])];
    }
    return [String(props.entries[1].id), String(props.entries[0].id)];
  }, [props]);

  const [findingSideA, setFindingSideA] = React.useState<string>("");
  const [findingSideB, setFindingSideB] = React.useState<string>("");

  // Cache loaded packets by key so swapping or re-selecting bindings is instant.
  const [packetCache, setPacketCache] = React.useState<Record<string, NormalizedPacketSide>>({});
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [retryToken, setRetryToken] = React.useState(0);

  // Reset side selections when dialog opens.
  React.useEffect(() => {
    if (!open) return;
    setError("");
    setSwappedTraffic(false);
    if (props.mode === "finding" && defaultBindingPair) {
      setFindingSideA(defaultBindingPair[0]);
      setFindingSideB(defaultBindingPair[1]);
    } else if (props.mode === "repeater" && defaultRepeaterPair) {
      setFindingSideA(defaultRepeaterPair[0]);
      setFindingSideB(defaultRepeaterPair[1]);
    }
  }, [open, props.mode, defaultBindingPair, defaultRepeaterPair]);

  React.useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const activeIdA =
    props.mode === "traffic"
      ? swappedTraffic
        ? props.exchanges[1].id
        : props.exchanges[0].id
      : props.mode === "repeater"
        ? findingSideA || defaultRepeaterPair?.[0] || ""
        : findingSideA || defaultBindingPair?.[0] || "";

  const activeIdB =
    props.mode === "traffic"
      ? swappedTraffic
        ? props.exchanges[0].id
        : props.exchanges[1].id
      : props.mode === "repeater"
        ? findingSideB || defaultRepeaterPair?.[1] || ""
        : findingSideB || defaultBindingPair?.[1] || "";

  const cacheKeyPrefix =
    props.mode === "traffic"
      ? "traffic:"
      : props.mode === "repeater"
        ? "repeater:"
        : `finding:${props.findingId}:${props.contextTask ?? ""}:`;
  const keyA = activeIdA ? `${cacheKeyPrefix}${activeIdA}` : "";
  const keyB = activeIdB ? `${cacheKeyPrefix}${activeIdB}` : "";

  const packetA = React.useMemo<NormalizedPacketSide | undefined>(() => {
    if (props.mode === "repeater") {
      const entry = props.entries.find((e) => String(e.id) === activeIdA);
      return entry ? { reqRaw: entry.raw_request, respRaw: entry.raw_response } : undefined;
    }
    return keyA ? packetCache[keyA] : undefined;
  }, [props, activeIdA, keyA, packetCache]);

  const packetB = React.useMemo<NormalizedPacketSide | undefined>(() => {
    if (props.mode === "repeater") {
      const entry = props.entries.find((e) => String(e.id) === activeIdB);
      return entry ? { reqRaw: entry.raw_request, respRaw: entry.raw_response } : undefined;
    }
    return keyB ? packetCache[keyB] : undefined;
  }, [props, activeIdB, keyB, packetCache]);

  // Fetch missing side(s) using existing endpoints (api.trafficExchange / api.findingTrafficDetail).
  // biome-ignore lint/correctness/useExhaustiveDependencies: retryToken intentionally re-triggers failed fetches.
  React.useEffect(() => {
    if (!open || props.mode === "repeater" || !activeIdA || !activeIdB) return;
    const missingA = !packetCache[keyA];
    const missingB = !packetCache[keyB];
    if (!missingA && !missingB) return;

    let active = true;
    setLoading(true);
    setError("");

    const fetchSide = async (id: string): Promise<NormalizedPacketSide> => {
      if (props.mode === "traffic") {
        const exchange = props.exchanges.find((e) => e.id === id) ?? props.exchanges[0];
        const detail = await api.trafficExchange(id);
        return normalizeTrafficDetail(detail, exchange);
      }
      if (props.mode === "finding") {
        const detail = await api.findingTrafficDetail(props.findingId, id, props.contextTask);
        return normalizeFindingDetail(detail);
      }
      return { reqRaw: "", respRaw: "" };
    };

    const tasks: Array<Promise<[string, NormalizedPacketSide]>> = [];
    if (missingA) tasks.push(fetchSide(activeIdA).then((v) => [keyA, v]));
    if (missingB && keyB !== keyA) tasks.push(fetchSide(activeIdB).then((v) => [keyB, v]));

    Promise.all(tasks)
      .then((entries) => {
        if (!active) return;
        setPacketCache((prev) => {
          const next = { ...prev };
          for (const [k, v] of entries) next[k] = v;
          return next;
        });
      })
      .catch((e: Error) => {
        if (active) setError(e.message || "加载流量报文失败");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [open, activeIdA, activeIdB, keyA, keyB, retryToken]);

  const summaryA = React.useMemo<SideSummary | null>(() => {
    if (props.mode === "traffic") {
      return summarizeExchange(swappedTraffic ? props.exchanges[1] : props.exchanges[0]);
    }
    if (props.mode === "repeater") {
      const entry = props.entries.find((e) => String(e.id) === activeIdA);
      return entry ? summarizeRepeaterEntry(entry) : null;
    }
    const binding = props.bindings.find((b) => b.id === activeIdA);
    return binding ? summarizeBinding(binding) : null;
  }, [props, swappedTraffic, activeIdA]);

  const summaryB = React.useMemo<SideSummary | null>(() => {
    if (props.mode === "traffic") {
      return summarizeExchange(swappedTraffic ? props.exchanges[0] : props.exchanges[1]);
    }
    if (props.mode === "repeater") {
      const entry = props.entries.find((e) => String(e.id) === activeIdB);
      return entry ? summarizeRepeaterEntry(entry) : null;
    }
    const binding = props.bindings.find((b) => b.id === activeIdB);
    return binding ? summarizeBinding(binding) : null;
  }, [props, swappedTraffic, activeIdB]);

  const reqDiff = React.useMemo(() => {
    if (!packetA || !packetB) return null;
    return computeHttpDiff(packetA.reqRaw, packetB.reqRaw, {
      formatJson,
      sideMetaA: packetA.reqMeta,
      sideMetaB: packetB.reqMeta,
    });
  }, [packetA, packetB, formatJson]);

  const respDiff = React.useMemo(() => {
    if (!packetA || !packetB) return null;
    return computeHttpDiff(packetA.respRaw, packetB.respRaw, {
      formatJson,
      sideMetaA: packetA.respMeta,
      sideMetaB: packetB.respMeta,
    });
  }, [packetA, packetB, formatJson]);

  const activeDiff = tab === "request" ? reqDiff : respDiff;
  const visibleRows = React.useMemo(() => {
    if (!activeDiff) return [];
    return onlyChanges ? filterDiffRowsWithContext(activeDiff.rows) : activeDiff.rows;
  }, [activeDiff, onlyChanges]);

  const handleSwap = () => {
    if (props.mode === "traffic") {
      setSwappedTraffic((prev) => !prev);
      return;
    }
    setFindingSideA(activeIdB);
    setFindingSideB(activeIdA);
  };

  const handleCopyRedacted = async () => {
    if (!packetA || !packetB) return;
    const rawA = tab === "request" ? packetA.reqRaw : packetA.respRaw;
    const rawB = tab === "request" ? packetB.reqRaw : packetB.respRaw;
    const metaA = tab === "request" ? packetA.reqMeta : packetA.respMeta;
    const metaB = tab === "request" ? packetB.reqMeta : packetB.respMeta;

    const unified = buildRedactedUnifiedDiff(rawA, rawB, redactRawHttpPacket, {
      formatJson,
      onlyChanges,
      sideMetaA: metaA,
      sideMetaB: metaB,
      labelA: formatSideCaption("A", summaryA),
      labelB: formatSideCaption("B", summaryB),
    });

    const ok = await copyText(unified);
    if (ok) {
      setCopied(true);
      toast.success("已复制脱敏差异");
    } else {
      toast.error("复制失败，请检查浏览器剪贴板权限");
    }
  };

  const methodSummary =
    summaryA && summaryB
      ? summaryA.method === summaryB.method
        ? summaryA.method
        : `${summaryA.method} → ${summaryB.method}`
      : "";

  const statusChanged = Boolean(summaryA && summaryB && summaryA.status !== summaryB.status);
  const byteDelta = activeDiff?.byteDelta ?? (summaryA && summaryB ? summaryB.respLen - summaryA.respLen : 0);

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <DialogContent
        className="flex h-[min(700px,88dvh)] w-full max-w-[calc(100%-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-[min(1160px,calc(100vw-2rem))]"
        data-testid="http-diff-dialog"
      >
        {/* Modal Header */}
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-background px-5 py-3.5 pr-12">
          <DialogTitle className="text-base font-semibold">HTTP 流量对比</DialogTitle>
          <DialogDescription className="sr-only">
            并排或统一对比两条 HTTP 请求与响应的起始行、头部和正文差异。
          </DialogDescription>
          {summaryA && summaryB ? (
            <div className="ml-1 flex flex-wrap items-center gap-1.5" data-testid="http-diff-summary-badges">
              <Badge variant="outline" className="font-mono text-xs">
                {methodSummary}
              </Badge>
              <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                {statusChanged ? (
                  <span className="inline-flex items-center gap-1">
                    <span className={statusBadgeTone(summaryA.status)}>{summaryA.status}</span>
                    <span className="text-muted-foreground">→</span>
                    <span className={statusBadgeTone(summaryB.status)}>{summaryB.status}</span>
                  </span>
                ) : (
                  <span className={statusBadgeTone(summaryA.status)}>{summaryA.status}</span>
                )}
              </Badge>
              <Badge
                variant="outline"
                className={cn(
                  "font-mono text-xs tabular-nums",
                  byteDelta > 0 && "border-green-300 text-green-700 dark:border-green-800 dark:text-green-400",
                  byteDelta < 0 && "border-red-300 text-red-700 dark:border-red-800 dark:text-red-400",
                )}
              >
                {formatSignedByteDelta(byteDelta)}
              </Badge>
            </div>
          ) : null}
        </div>

        {/* Comparison Header Bar (Side A / Swap / Side B) */}
        <div className="flex shrink-0 flex-col gap-2 border-b bg-muted/35 px-5 py-2.5 md:flex-row md:items-center md:gap-3">
          {props.mode === "finding" ? (
            <div className="min-w-0 flex-1">
              <Select value={activeIdA} onValueChange={setFindingSideA}>
                <SelectTrigger
                  aria-label="选择 A 侧证据"
                  className="h-8 w-full bg-background font-mono text-xs tabular-nums"
                  data-testid="diff-side-a-select"
                >
                  <SelectValue placeholder="选择 A 侧证据" />
                </SelectTrigger>
                <SelectContent>
                  {props.bindings.map((b, idx) => (
                    <SelectItem key={b.id} value={b.id} className="font-mono text-xs">
                      {idx + 1}. {formatSideCaption("A", summarizeBinding(b))}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : props.mode === "repeater" ? (
            <div className="min-w-0 flex-1">
              <Select value={activeIdA} onValueChange={setFindingSideA}>
                <SelectTrigger
                  aria-label="选择 A 侧重放记录"
                  className="h-8 w-full bg-background font-mono text-xs tabular-nums"
                  data-testid="diff-side-a-select"
                >
                  <SelectValue placeholder="选择 A 侧重放记录" />
                </SelectTrigger>
                <SelectContent>
                  {props.entries.map((entry) => (
                    <SelectItem key={entry.id} value={String(entry.id)} className="font-mono text-xs">
                      {formatSideCaption("A", summarizeRepeaterEntry(entry))}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <div
              className="min-w-0 flex-1 truncate rounded-md border bg-background px-3 py-1.5 font-mono text-xs text-foreground tabular-nums"
              title={summaryA?.url}
              data-testid="diff-side-a-label"
            >
              {formatSideCaption("A", summaryA)}
            </div>
          )}

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 shrink-0 gap-1.5 bg-background text-xs"
            onClick={handleSwap}
            data-testid="diff-swap-btn"
          >
            <ArrowLeftRightIcon className="size-3.5" />
            交换 A/B
          </Button>

          {props.mode === "finding" ? (
            <div className="min-w-0 flex-1">
              <Select value={activeIdB} onValueChange={setFindingSideB}>
                <SelectTrigger
                  aria-label="选择 B 侧证据"
                  className="h-8 w-full bg-background font-mono text-xs tabular-nums"
                  data-testid="diff-side-b-select"
                >
                  <SelectValue placeholder="选择 B 侧证据" />
                </SelectTrigger>
                <SelectContent>
                  {props.bindings.map((b, idx) => (
                    <SelectItem key={b.id} value={b.id} className="font-mono text-xs">
                      {idx + 1}. {formatSideCaption("B", summarizeBinding(b))}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : props.mode === "repeater" ? (
            <div className="min-w-0 flex-1">
              <Select value={activeIdB} onValueChange={setFindingSideB}>
                <SelectTrigger
                  aria-label="选择 B 侧重放记录"
                  className="h-8 w-full bg-background font-mono text-xs tabular-nums"
                  data-testid="diff-side-b-select"
                >
                  <SelectValue placeholder="选择 B 侧重放记录" />
                </SelectTrigger>
                <SelectContent>
                  {props.entries.map((entry) => (
                    <SelectItem key={entry.id} value={String(entry.id)} className="font-mono text-xs">
                      {formatSideCaption("B", summarizeRepeaterEntry(entry))}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <div
              className="min-w-0 flex-1 truncate rounded-md border bg-background px-3 py-1.5 font-mono text-xs text-foreground tabular-nums"
              title={summaryB?.url}
              data-testid="diff-side-b-label"
            >
              {formatSideCaption("B", summaryB)}
            </div>
          )}
        </div>

        {/* Tabs: Control Strip + Notices + Main Diff Body */}
        <Tabs
          value={tab}
          onValueChange={(next) => {
            if (next === "request" || next === "response") setTab(next);
          }}
          className="flex min-h-0 flex-1 flex-col gap-0"
        >
          {/* Control Strip */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b bg-background px-5 py-2">
            {/* Left: Request / Response tabs */}
            <TabsList aria-label="对比报文类型" className="h-auto gap-1 bg-transparent p-0">
              <TabsTrigger
                value="request"
                data-testid="diff-tab-request"
                className="flex-none gap-1.5 rounded-md border border-transparent px-3 py-1.5 text-xs font-medium text-muted-foreground shadow-none hover:bg-muted/40 hover:text-foreground data-active:border-border data-active:bg-muted/60 data-active:font-semibold data-active:text-foreground data-active:shadow-none dark:data-active:border-border dark:data-active:bg-muted/60"
              >
                <span>请求 Request</span>
                {reqDiff && reqDiff.stats.totalChanges > 0 ? (
                  <span className="rounded bg-muted px-1 py-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                    {reqDiff.stats.totalChanges}
                  </span>
                ) : null}
              </TabsTrigger>
              <TabsTrigger
                value="response"
                data-testid="diff-tab-response"
                className="flex-none gap-1.5 rounded-md border border-transparent px-3 py-1.5 text-xs font-medium text-muted-foreground shadow-none hover:bg-muted/40 hover:text-foreground data-active:border-border data-active:bg-muted/60 data-active:font-semibold data-active:text-foreground data-active:shadow-none dark:data-active:border-border dark:data-active:bg-muted/60"
              >
                <span>响应 Response</span>
                {respDiff && respDiff.stats.totalChanges > 0 ? (
                  <span className="rounded bg-muted px-1 py-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                    {respDiff.stats.totalChanges}
                  </span>
                ) : null}
              </TabsTrigger>
            </TabsList>

            {/* Right: View controls */}
            <div className="flex flex-wrap items-center gap-1.5">
              <ToggleGroup
                type="single"
                size="sm"
                spacing={0}
                value={viewMode}
                onValueChange={(next) => {
                  if (next === "split" || next === "unified") setViewMode(next);
                }}
                aria-label="对比视图模式"
                className="rounded-md border bg-background p-0.5"
              >
                <ToggleGroupItem
                  value="split"
                  data-testid="diff-mode-split"
                  className="h-auto rounded-sm! px-2.5! py-1 text-xs font-medium text-muted-foreground hover:bg-transparent hover:text-foreground data-[state=on]:bg-primary data-[state=on]:text-primary-foreground data-[state=on]:hover:bg-primary data-[state=on]:hover:text-primary-foreground"
                >
                  并排对比
                </ToggleGroupItem>
                <ToggleGroupItem
                  value="unified"
                  data-testid="diff-mode-unified"
                  className="h-auto rounded-sm! px-2.5! py-1 text-xs font-medium text-muted-foreground hover:bg-transparent hover:text-foreground data-[state=on]:bg-primary data-[state=on]:text-primary-foreground data-[state=on]:hover:bg-primary data-[state=on]:hover:text-primary-foreground"
                >
                  统一视图
                </ToggleGroupItem>
              </ToggleGroup>

              <Button
                type="button"
                variant={onlyChanges ? "secondary" : "outline"}
                size="sm"
                className={cn("h-7 px-2.5 text-xs", onlyChanges && "border-primary/40 font-semibold")}
                aria-pressed={onlyChanges}
                onClick={() => setOnlyChanges((prev) => !prev)}
                data-testid="diff-only-changes-btn"
              >
                仅看差异
              </Button>

              <Button
                type="button"
                variant={wrapLines ? "secondary" : "outline"}
                size="sm"
                className={cn("h-7 gap-1 px-2.5 text-xs", wrapLines && "border-primary/40 font-semibold")}
                aria-pressed={wrapLines}
                onClick={() => setWrapLines((prev) => !prev)}
                data-testid="diff-wrap-btn"
              >
                <WrapTextIcon className="size-3.5" />
                自动换行
              </Button>

              <Button
                type="button"
                variant={formatJson ? "secondary" : "outline"}
                size="sm"
                className={cn("h-7 px-2.5 text-xs", formatJson && "border-primary/40 font-semibold")}
                aria-pressed={formatJson}
                onClick={() => setFormatJson((prev) => !prev)}
                data-testid="diff-format-json-btn"
              >
                格式化 JSON
              </Button>

              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2.5 text-xs"
                disabled={!activeDiff || loading}
                onClick={() => void handleCopyRedacted()}
                data-testid="diff-copy-redacted-btn"
              >
                {copied ? <CheckIcon className="size-3.5 text-green-600" /> : <CopyIcon className="size-3.5" />}
                复制脱敏差异
              </Button>
            </div>
          </div>

          {/* Non-blocking Notices (binary / oversized / truncated) */}
          {activeDiff && activeDiff.notices.length > 0 ? (
            <div
              className="flex shrink-0 items-start gap-2 border-b bg-amber-50/80 px-5 py-2 text-xs text-amber-900 dark:bg-amber-950/35 dark:text-amber-200"
              role="status"
              data-testid="http-diff-notice"
            >
              <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
              <div className="flex flex-col gap-0.5">
                {activeDiff.notices.map((n, idx) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: notices are short immutable lists per diff run.
                  <span key={idx}>{n.message}</span>
                ))}
              </div>
            </div>
          ) : null}

          {/* Main Diff Body */}
          {(["request", "response"] as const).map((panelTab) => (
            <TabsContent
              key={panelTab}
              value={panelTab}
              className="min-h-0 flex-1 overflow-auto bg-background font-mono text-[13px] data-[state=inactive]:hidden"
            >
              {error ? (
                <div className="p-5">
                  <Alert variant="destructive">
                    <AlertDescription className="flex items-center justify-between gap-3">
                      <span>{error}</span>
                      <Button variant="outline" size="sm" onClick={() => setRetryToken((n) => n + 1)}>
                        重试
                      </Button>
                    </AlertDescription>
                  </Alert>
                </div>
              ) : loading && (!packetA || !packetB) ? (
                <div className="flex flex-col gap-3 p-5">
                  <div className="flex items-center gap-2 font-sans text-xs text-muted-foreground">
                    <Loader2Icon className="size-3.5 animate-spin" />
                    正在加载两条流量报文…
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <Skeleton className="h-64 w-full" />
                    <Skeleton className="h-64 w-full" />
                  </div>
                </div>
              ) : !activeDiff ? (
                <div className="flex h-full items-center justify-center p-8 font-sans text-sm text-muted-foreground">
                  暂无可对比的报文内容。
                </div>
              ) : visibleRows.length === 0 ? (
                <div className="flex h-full items-center justify-center p-8 font-sans text-sm text-muted-foreground">
                  当前{panelTab === "request" ? "请求" : "响应"}报文完全一致，无差异。
                </div>
              ) : viewMode === "split" ? (
                <SplitDiffRows rows={visibleRows} wrapLines={wrapLines} />
              ) : (
                <UnifiedDiffRows rows={visibleRows} wrapLines={wrapLines} />
              )}
            </TabsContent>
          ))}
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
