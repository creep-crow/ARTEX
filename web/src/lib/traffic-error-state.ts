import type { TrafficHost, TrafficResp } from "./types";

export type TrafficDeleteMode = "filter" | "selected" | "all";

export interface TrafficPollOutcome {
  hasLoadedTraffic: boolean;
  traffic: TrafficResp | null;
  trafficError: unknown;
  trafficRefreshError: unknown;
  hosts: TrafficHost[];
  hostsError: unknown;
}

export function resolveTrafficPollOutcome(params: {
  hasLoadedTraffic: boolean;
  currentTraffic: TrafficResp | null;
  currentHosts: TrafficHost[];
  trafficResult: PromiseSettledResult<TrafficResp>;
  hostsResult: PromiseSettledResult<{ hosts?: TrafficHost[] }>;
}): TrafficPollOutcome {
  const { currentTraffic, currentHosts, trafficResult, hostsResult } = params;
  let hasLoadedTraffic = params.hasLoadedTraffic;
  let traffic = currentTraffic;
  let trafficError: unknown = null;
  let trafficRefreshError: unknown = null;

  if (trafficResult.status === "fulfilled") {
    hasLoadedTraffic = true;
    traffic = trafficResult.value;
    trafficError = null;
    trafficRefreshError = null;
  } else if (hasLoadedTraffic) {
    trafficError = null;
    trafficRefreshError = trafficResult.reason;
  } else {
    trafficError = trafficResult.reason;
    trafficRefreshError = null;
  }

  let hosts = currentHosts;
  let hostsError: unknown = null;
  if (hostsResult.status === "fulfilled") {
    hosts = hostsResult.value.hosts ?? [];
    hostsError = null;
  } else {
    hostsError = hostsResult.reason;
  }

  return {
    hasLoadedTraffic,
    traffic,
    trafficError,
    trafficRefreshError,
    hosts,
    hostsError,
  };
}

export type TrafficHeaderState =
  | { kind: "enabled"; label: "录制中"; count: number }
  | { kind: "disabled"; label: "已停用"; count: number }
  | { kind: "error"; label: "加载失败"; countText: "暂不可用" }
  | { kind: "loading"; label: "加载中…"; countText: "加载中…" };

export function getTrafficHeaderState(traffic: TrafficResp | null, trafficError: unknown): TrafficHeaderState {
  if (traffic !== null) {
    const count = traffic.count ?? 0;
    return traffic.enabled ? { kind: "enabled", label: "录制中", count } : { kind: "disabled", label: "已停用", count };
  }
  if (trafficError !== null && trafficError !== undefined) {
    return { kind: "error", label: "加载失败", countText: "暂不可用" };
  }
  return { kind: "loading", label: "加载中…", countText: "加载中…" };
}

export function formatTrafficDeleteSuccess(
  mode: TrafficDeleteMode,
  result: { deleted: number; reclaimed?: number },
  formatReclaimedBytes: (bytes: number) => string,
): string {
  if (mode === "all") {
    const reclaimed = result.reclaimed ?? 0;
    const freed = reclaimed > 0 ? `，释放 ${formatReclaimedBytes(reclaimed)} 存储` : "";
    return `已清空 ${result.deleted} 条流量${freed}`;
  }
  return `已删除 ${result.deleted} 条流量`;
}

export function formatTrafficDeleteError(
  mode: TrafficDeleteMode,
  error: unknown,
  formatError: (err: unknown, fallback?: string) => string,
): { detail: string; toastMessage: string } {
  const verb = mode === "all" ? "清空" : "删除";
  const detail = formatError(error, `${verb}流量失败，请稍后重试`);
  return {
    detail,
    toastMessage: `${verb}失败：${detail}`,
  };
}

export function resolveRewriteRulesError(
  hasLoadedRules: boolean,
  error: unknown,
): { error: unknown; refreshError: unknown } {
  if (hasLoadedRules) {
    return { error: null, refreshError: error };
  }
  return { error, refreshError: null };
}
