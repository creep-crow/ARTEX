import type { TrafficFilterConfig, TrafficFilterPreset, TrafficFilterPresetVisibility } from "./types";

export interface TrafficFilterState {
  host: string;
  method: string;
  query: string;
  body: string;
  path: string;
  status: string;
  respMin: string;
  respMax: string;
  mimeTypes: string[];
  hideStatic: boolean;
  inScope: boolean;
  scopeTaskId: string; // "" = all live tasks, else numeric task id
  excludeHosts: string[];
  excludePaths: string[];
  excludeStatus: string[];
  excludeMimes: string[];
}

export const DEFAULT_TRAFFIC_FILTER_STATE: TrafficFilterState = {
  host: "",
  method: "all",
  query: "",
  body: "",
  path: "",
  status: "all",
  respMin: "",
  respMax: "",
  mimeTypes: [],
  hideStatic: false,
  inScope: false,
  scopeTaskId: "",
  excludeHosts: [],
  excludePaths: [],
  excludeStatus: [],
  excludeMimes: [],
};

export interface MimeOption {
  value: string;
  label: string;
}

export const MIME_OPTIONS: MimeOption[] = [
  { value: "json", label: "JSON" },
  { value: "html", label: "HTML" },
  { value: "xml", label: "XML" },
  { value: "script", label: "JavaScript" },
  { value: "css", label: "CSS" },
  { value: "text", label: "纯文本" },
  { value: "image", label: "图片" },
  { value: "font", label: "字体" },
  { value: "media", label: "音视频" },
  { value: "binary", label: "二进制" },
];

const MIME_LABEL_MAP = new Map<string, string>(MIME_OPTIONS.map((o) => [o.value, o.label]));

export function mimeLabel(token: string): string {
  return MIME_LABEL_MAP.get(token.toLowerCase()) ?? token;
}

export function normalizeTokenList(values: string[] | undefined | null): string[] {
  if (!values || values.length === 0) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const v = raw.trim();
    if (!v) continue;
    const key = v.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(v);
  }
  return out;
}

function parseBoolParam(val: string | null): boolean {
  if (!val) return false;
  const s = val.trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

function parseListParam(params: URLSearchParams, key: string): string[] {
  const raw = params.getAll(key);
  if (raw.length === 0) return [];
  const items: string[] = [];
  for (const entry of raw) {
    for (const part of entry.split(",")) {
      const trimmed = part.trim();
      if (trimmed) items.push(trimmed);
    }
  }
  return normalizeTokenList(items);
}

export function parseTrafficFiltersFromSearch(search: string): {
  filters: TrafficFilterState;
  presetId: number | null;
} {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const rawMethod = (params.get("method") ?? "").trim().toUpperCase();
  const rawStatus = (params.get("status") ?? "").trim().toLowerCase();
  const rawScopeTask = (params.get("scope_task_id") ?? "").trim();
  const rawPreset = (params.get("preset") ?? "").trim();
  const parsedPreset = rawPreset && /^\d+$/.test(rawPreset) ? Number(rawPreset) : null;

  return {
    filters: {
      host: (params.get("host") ?? "").trim(),
      method: rawMethod && rawMethod !== "ALL" ? rawMethod : "all",
      query: (params.get("q") ?? "").trim(),
      body: (params.get("body") ?? "").trim(),
      path: (params.get("path") ?? "").trim(),
      status: rawStatus && rawStatus !== "all" ? rawStatus : "all",
      respMin: (params.get("resp_min") ?? "").trim(),
      respMax: (params.get("resp_max") ?? "").trim(),
      mimeTypes: parseListParam(params, "mime"),
      hideStatic: parseBoolParam(params.get("hide_static")),
      inScope: parseBoolParam(params.get("in_scope")),
      scopeTaskId: /^\d+$/.test(rawScopeTask) ? rawScopeTask : "",
      excludeHosts: parseListParam(params, "exclude_host"),
      excludePaths: parseListParam(params, "exclude_path"),
      excludeStatus: parseListParam(params, "exclude_status"),
      excludeMimes: parseListParam(params, "exclude_mime"),
    },
    presetId: parsedPreset && parsedPreset > 0 ? parsedPreset : null,
  };
}

export interface SerializeTrafficFiltersOptions {
  /**
   * Sensitive free-text search inputs (`q` and `body`) are omitted from
   * shareable URLs by default so copying or logging the address bar never leaks
   * credentials, tokens, or PII. Pass `true` only when explicitly opting in.
   */
  includeSensitiveText?: boolean;
}

export function serializeTrafficFiltersToSearch(
  filters: TrafficFilterState,
  presetId: number | null,
  options?: SerializeTrafficFiltersOptions,
): string {
  const includeSensitiveText = options?.includeSensitiveText === true;
  const params = new URLSearchParams();
  if (presetId && presetId > 0) params.set("preset", String(presetId));
  if (filters.host.trim()) params.set("host", filters.host.trim());
  if (filters.method && filters.method !== "all") params.set("method", filters.method);
  if (includeSensitiveText && filters.query.trim()) params.set("q", filters.query.trim());
  if (includeSensitiveText && filters.body.trim()) params.set("body", filters.body.trim());
  if (filters.path.trim()) params.set("path", filters.path.trim());
  if (filters.status && filters.status !== "all") params.set("status", filters.status);
  if (filters.respMin.trim()) params.set("resp_min", filters.respMin.trim());
  if (filters.respMax.trim()) params.set("resp_max", filters.respMax.trim());
  for (const m of normalizeTokenList(filters.mimeTypes)) params.append("mime", m);
  if (filters.hideStatic) params.set("hide_static", "1");
  if (filters.inScope) params.set("in_scope", "1");
  if (filters.inScope && filters.scopeTaskId.trim()) params.set("scope_task_id", filters.scopeTaskId.trim());
  for (const h of normalizeTokenList(filters.excludeHosts)) params.append("exclude_host", h);
  for (const p of normalizeTokenList(filters.excludePaths)) params.append("exclude_path", p);
  for (const s of normalizeTokenList(filters.excludeStatus)) params.append("exclude_status", s);
  for (const m of normalizeTokenList(filters.excludeMimes)) params.append("exclude_mime", m);
  return params.toString();
}

export function buildTrafficPageUrl(
  basePath: string,
  filters: TrafficFilterState,
  presetId: number | null,
  opts?: { tab?: string; hash?: string },
): string {
  const params = new URLSearchParams(serializeTrafficFiltersToSearch(filters, presetId));
  if (opts?.tab === "rules" || opts?.tab === "repeater") {
    params.set("tab", opts.tab);
  }
  const qs = params.toString();
  const hash = opts?.hash ?? "";
  return `${basePath}${qs ? `?${qs}` : ""}${hash}`;
}

export interface TrafficQueryOptions {
  body?: string;
  path?: string;
  status?: string;
  respMin?: string;
  respMax?: string;
  mimeTypes?: string[];
  hideStatic?: boolean;
  inScope?: boolean;
  scopeTaskId?: string;
  excludeHosts?: string[];
  excludePaths?: string[];
  excludeStatus?: string[];
  excludeMimes?: string[];
  sort?: string;
  order?: string;
}

export interface TrafficQueryPayload {
  page: number;
  size: number;
  host?: string;
  method?: string;
  q?: string;
  body?: string;
  path?: string;
  status?: string;
  resp_min?: number;
  resp_max?: number;
  mime?: string[];
  hide_static?: boolean;
  in_scope?: boolean;
  scope_task_id?: number;
  exclude_host?: string[];
  exclude_path?: string[];
  exclude_status?: string[];
  exclude_mime?: string[];
  sort?: string;
  order?: string;
}

export interface TrafficQueryRequestSpec {
  method: "POST";
  path: "/traffic/query";
  body: TrafficQueryPayload;
}

/**
 * Builds the backend traffic query request using POST /traffic/query with a
 * JSON body so sensitive free-text search terms (`q` and `body`) never appear
 * in request URLs or access logs.
 */
export function buildTrafficQueryRequest(
  page = 0,
  size = 100,
  host = "",
  method = "",
  q = "",
  opts: TrafficQueryOptions = {},
): TrafficQueryRequestSpec {
  const payload: TrafficQueryPayload = { page, size };
  if (host) payload.host = host;
  if (method && method !== "all") payload.method = method;
  if (q) payload.q = q;
  if (opts.body) payload.body = opts.body;
  if (opts.path) payload.path = opts.path;
  if (opts.status && opts.status !== "all") payload.status = opts.status;
  if (opts.respMin && /^\d+$/.test(opts.respMin.trim())) {
    payload.resp_min = Number.parseInt(opts.respMin.trim(), 10);
  }
  if (opts.respMax && /^\d+$/.test(opts.respMax.trim())) {
    payload.resp_max = Number.parseInt(opts.respMax.trim(), 10);
  }
  const mime = normalizeTokenList(opts.mimeTypes);
  if (mime.length > 0) payload.mime = mime;
  if (opts.hideStatic) payload.hide_static = true;
  if (opts.inScope) payload.in_scope = true;
  if (opts.inScope && opts.scopeTaskId && /^\d+$/.test(opts.scopeTaskId.trim())) {
    payload.scope_task_id = Number.parseInt(opts.scopeTaskId.trim(), 10);
  }
  const excludeHost = normalizeTokenList(opts.excludeHosts);
  if (excludeHost.length > 0) payload.exclude_host = excludeHost;
  const excludePath = normalizeTokenList(opts.excludePaths);
  if (excludePath.length > 0) payload.exclude_path = excludePath;
  const excludeStatus = normalizeTokenList(opts.excludeStatus);
  if (excludeStatus.length > 0) payload.exclude_status = excludeStatus;
  const excludeMime = normalizeTokenList(opts.excludeMimes);
  if (excludeMime.length > 0) payload.exclude_mime = excludeMime;
  if (opts.sort) payload.sort = opts.sort;
  if (opts.order) payload.order = opts.order;

  return {
    method: "POST",
    path: "/traffic/query",
    body: payload,
  };
}

export function hasSensitiveTrafficFilterText(state: TrafficFilterState): boolean {
  return Boolean(state.query.trim() || state.body.trim());
}

/**
 * Computes the next page filter state after deleting a saved preset.
 * - If the deleted preset was active, all filters (including sensitive `query`
 *   and `body` text) and `presetId` are reset to defaults so nothing from the
 *   deleted preset remains in page inputs or the URL.
 * - Even if the deleted preset was already deselected, any matching sensitive
 *   `query` or `body` text originating from that preset is cleared.
 */
export function clearDeletedPresetFromState(
  current: TrafficFilterState,
  activePresetId: number | null,
  deletedPreset: { id: number; filters?: TrafficFilterConfig | null },
): { filters: TrafficFilterState; presetId: number | null } {
  if (activePresetId === deletedPreset.id) {
    return {
      filters: { ...DEFAULT_TRAFFIC_FILTER_STATE },
      presetId: null,
    };
  }
  const deletedQ = (deletedPreset.filters?.q ?? "").trim();
  const deletedBody = (deletedPreset.filters?.body ?? "").trim();
  const clearQ = Boolean(deletedQ && current.query.trim() === deletedQ);
  const clearBody = Boolean(deletedBody && current.body.trim() === deletedBody);
  if (!clearQ && !clearBody) {
    return { filters: current, presetId: activePresetId };
  }
  return {
    filters: {
      ...current,
      query: clearQ ? "" : current.query,
      body: clearBody ? "" : current.body,
    },
    presetId: activePresetId,
  };
}

export function filterConfigToState(cfg?: TrafficFilterConfig | null): TrafficFilterState {
  if (!cfg) return { ...DEFAULT_TRAFFIC_FILTER_STATE };
  const method = (cfg.method ?? "").trim().toUpperCase();
  const status = (cfg.status ?? "").trim().toLowerCase();
  return {
    host: (cfg.host ?? "").trim(),
    method: method && method !== "ALL" ? method : "all",
    query: (cfg.q ?? "").trim(),
    body: (cfg.body ?? "").trim(),
    path: (cfg.path ?? "").trim(),
    status: status && status !== "all" ? status : "all",
    respMin: (cfg.resp_min ?? "").trim(),
    respMax: (cfg.resp_max ?? "").trim(),
    mimeTypes: normalizeTokenList(cfg.mime_types),
    hideStatic: Boolean(cfg.hide_static),
    inScope: Boolean(cfg.in_scope),
    scopeTaskId: cfg.scope_task_id && cfg.scope_task_id > 0 ? String(cfg.scope_task_id) : "",
    excludeHosts: normalizeTokenList(cfg.exclude_hosts),
    excludePaths: normalizeTokenList(cfg.exclude_paths),
    excludeStatus: normalizeTokenList(cfg.exclude_status),
    excludeMimes: normalizeTokenList(cfg.exclude_mimes),
  };
}

export function stateToFilterConfig(state: TrafficFilterState): TrafficFilterConfig {
  const cfg: TrafficFilterConfig = {};
  if (state.host.trim()) cfg.host = state.host.trim();
  if (state.method && state.method !== "all") cfg.method = state.method;
  if (state.query.trim()) cfg.q = state.query.trim();
  if (state.body.trim()) cfg.body = state.body.trim();
  if (state.path.trim()) cfg.path = state.path.trim();
  if (state.status && state.status !== "all") cfg.status = state.status;
  if (state.respMin.trim()) cfg.resp_min = state.respMin.trim();
  if (state.respMax.trim()) cfg.resp_max = state.respMax.trim();
  const mimes = normalizeTokenList(state.mimeTypes);
  if (mimes.length > 0) cfg.mime_types = mimes;
  if (state.hideStatic) cfg.hide_static = true;
  if (state.inScope) cfg.in_scope = true;
  if (state.inScope && state.scopeTaskId.trim() && /^\d+$/.test(state.scopeTaskId.trim())) {
    cfg.scope_task_id = Number(state.scopeTaskId.trim());
  }
  const exHosts = normalizeTokenList(state.excludeHosts);
  if (exHosts.length > 0) cfg.exclude_hosts = exHosts;
  const exPaths = normalizeTokenList(state.excludePaths);
  if (exPaths.length > 0) cfg.exclude_paths = exPaths;
  const exStatus = normalizeTokenList(state.excludeStatus);
  if (exStatus.length > 0) cfg.exclude_status = exStatus;
  const exMimes = normalizeTokenList(state.excludeMimes);
  if (exMimes.length > 0) cfg.exclude_mimes = exMimes;
  return cfg;
}

export function countExclusions(state: TrafficFilterState): number {
  return state.excludeHosts.length + state.excludePaths.length + state.excludeStatus.length + state.excludeMimes.length;
}

export function hasAnyTrafficFilter(state: TrafficFilterState): boolean {
  return (
    Boolean(
      state.host.trim() ||
        state.query.trim() ||
        state.body.trim() ||
        state.path.trim() ||
        state.respMin.trim() ||
        state.respMax.trim(),
    ) ||
    state.method !== "all" ||
    state.status !== "all" ||
    state.mimeTypes.length > 0 ||
    state.hideStatic ||
    state.inScope ||
    countExclusions(state) > 0
  );
}

export interface ExclusionChip {
  kind: "host" | "path" | "status" | "mime";
  value: string;
  label: string;
}

export function buildExclusionChips(state: TrafficFilterState): ExclusionChip[] {
  const chips: ExclusionChip[] = [];
  for (const h of state.excludeHosts) {
    chips.push({ kind: "host", value: h, label: `排除 host: ${h}` });
  }
  for (const p of state.excludePaths) {
    chips.push({ kind: "path", value: p, label: `排除路径: ${p}` });
  }
  for (const s of state.excludeStatus) {
    chips.push({ kind: "status", value: s, label: `排除状态码: ${s}` });
  }
  for (const m of state.excludeMimes) {
    chips.push({ kind: "mime", value: m, label: `排除 MIME: ${mimeLabel(m)}` });
  }
  return chips;
}

export function canCreateTrafficPreset(currentUserRole?: string): boolean {
  const role = (currentUserRole ?? "").trim().toLowerCase();
  if (!role) return true;
  return role === "admin" || role === "operator";
}

export function canEditTrafficPreset(
  preset: Pick<TrafficFilterPreset, "builtin" | "owner"> | null | undefined,
  currentUserId?: string,
  currentUserRole?: string,
): boolean {
  if (!preset || preset.builtin) return false;
  if (!canCreateTrafficPreset(currentUserRole)) return false;
  const uid = (currentUserId ?? "").trim();
  const owner = (preset.owner ?? "").trim();
  return uid !== "" && owner !== "" && uid === owner;
}

export interface SavePresetDialogDefaults {
  canOverwrite: boolean;
  overwrite: boolean;
  name: string;
  description: string;
  visibility: TrafficFilterPresetVisibility;
  isOthersShared: boolean;
}

export function getSavePresetDialogDefaults(
  activePreset:
    | Pick<TrafficFilterPreset, "builtin" | "owner" | "name" | "description" | "visibility">
    | null
    | undefined,
  currentUserId?: string,
  currentUserRole?: string,
): SavePresetDialogDefaults {
  const canOverwrite = canEditTrafficPreset(activePreset, currentUserId, currentUserRole);
  if (canOverwrite && activePreset) {
    return {
      canOverwrite: true,
      overwrite: true,
      name: activePreset.name,
      description: activePreset.description,
      visibility: activePreset.visibility,
      isOthersShared: false,
    };
  }
  const isOthersShared = Boolean(activePreset && !activePreset.builtin && !canOverwrite);
  if (isOthersShared && activePreset) {
    return {
      canOverwrite: false,
      overwrite: false,
      name: `${activePreset.name} (副本)`,
      description: activePreset.description,
      visibility: "private",
      isOthersShared: true,
    };
  }
  return {
    canOverwrite: false,
    overwrite: false,
    name: "",
    description: "",
    visibility: "private",
    isOthersShared: false,
  };
}
