import type {
  ProxyRewriteAction,
  ProxyRewriteMatchMode,
  ProxyRewriteRule,
  ProxyRewriteRuleInput,
  ProxyRewriteRuleUpdateInput,
  ProxyRewriteScopeType,
  ProxyRewriteSection,
} from "@/lib/types";

export const REWRITE_SCOPE_OPTIONS: { value: ProxyRewriteScopeType; label: string; placeholder: string }[] = [
  { value: "exact_host", label: "精确域名", placeholder: "api.acme.com 或 127.0.0.1:8080" },
  { value: "wildcard_host", label: "通配子域 (*.domain)", placeholder: "*.acme.com" },
  { value: "url_regex", label: "URL 正则", placeholder: "^https://api\\.acme\\.com/v1/" },
];

export const REWRITE_SECTION_OPTIONS: { value: ProxyRewriteSection; label: string }[] = [
  { value: "request_header", label: "请求头" },
  { value: "request_query", label: "请求参数" },
  { value: "request_body", label: "请求体" },
  { value: "response_header", label: "响应头" },
  { value: "response_body", label: "响应体" },
];

export const REWRITE_ACTION_OPTIONS: { value: ProxyRewriteAction; label: string; shortLabel: string }[] = [
  { value: "set", label: "设置 / 覆盖值", shortLabel: "设置" },
  { value: "add", label: "添加(无则新增)", shortLabel: "添加(无则新增)" },
  { value: "replace", label: "替换 (子串/正则)", shortLabel: "替换" },
  { value: "remove", label: "移除", shortLabel: "移除" },
];

export const REWRITE_MATCH_MODE_OPTIONS: { value: ProxyRewriteMatchMode; label: string }[] = [
  { value: "string", label: "字符串" },
  { value: "regex", label: "正则表达式" },
];

export const REWRITE_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;

export const REWRITE_SECTION_LABEL: Record<ProxyRewriteSection, string> = {
  request_header: "请求头",
  request_query: "请求参数",
  request_body: "请求体",
  response_header: "响应头",
  response_body: "响应体",
};

export const REWRITE_ACTION_LABEL: Record<ProxyRewriteAction, string> = {
  set: "设置",
  add: "添加(无则新增)",
  replace: "替换",
  remove: "移除",
};

export function rewriteActionBadgeClass(action: ProxyRewriteAction): string {
  switch (action) {
    case "set":
      return "border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-blue-400";
    case "add":
      return "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400";
    case "replace":
      return "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-400";
    case "remove":
      return "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-400";
  }
}

const SENSITIVE_KEY_RE =
  /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i;
const SENSITIVE_SUBSTR_RE = /(token|secret|apikey|api_key|api-key|auth|cookie|password|passwd|session|credential)/i;

export function isSensitiveRewriteKey(section: ProxyRewriteSection, key: string): boolean {
  if (section !== "request_header" && section !== "response_header" && section !== "request_query") {
    return false;
  }
  const trimmed = key.trim();
  if (!trimmed) return false;
  return SENSITIVE_KEY_RE.test(trimmed) || SENSITIVE_SUBSTR_RE.test(trimmed);
}

export function isSensitiveRewriteRule(
  rule: Pick<ProxyRewriteRuleInput, "section" | "action" | "match_key" | "match_pattern" | "replace_value"> & {
    sensitive?: boolean;
    has_match_pattern?: boolean;
    has_replace_value?: boolean;
  },
): boolean {
  if (rule.action === "remove") return false;
  if (rule.sensitive) return true;
  if (!isSensitiveRewriteKey(rule.section, rule.match_key)) return false;
  return Boolean(rule.replace_value || rule.match_pattern || rule.has_replace_value || rule.has_match_pattern);
}

export function maskSecretValue(value: string): string {
  if (!value) return "";
  return "••••••••";
}

function formatPattern(pattern: string, mode: ProxyRewriteMatchMode): string {
  if (!pattern) return "*";
  return mode === "regex" ? `/${pattern}/` : pattern;
}

export function formatRewriteMatchSummary(
  rule: Pick<
    ProxyRewriteRuleInput,
    "section" | "action" | "match_key" | "match_mode" | "match_pattern" | "replace_value"
  > & {
    sensitive?: boolean;
    has_match_pattern?: boolean;
    has_replace_value?: boolean;
  },
  revealed: boolean,
): string {
  const sensitive = isSensitiveRewriteRule(rule);
  const hasVal = Boolean(rule.replace_value || rule.has_replace_value);
  const hasOld = Boolean(rule.match_pattern || rule.has_match_pattern);
  const val = sensitive && !revealed ? (hasVal ? "••••••••" : "") : rule.replace_value;
  const oldPattern =
    sensitive && !revealed ? (hasOld ? "••••••••" : "*") : formatPattern(rule.match_pattern, rule.match_mode);

  if (rule.section === "request_header" || rule.section === "response_header") {
    if (rule.action === "remove") {
      return rule.match_key || "(全部)";
    }
    if (rule.action === "replace") {
      const target = rule.match_key ? `${rule.match_key}: ` : "";
      return `${target}${oldPattern} → ${val}`;
    }
    return `${rule.match_key}: ${val}`;
  }

  if (rule.section === "request_query") {
    if (rule.action === "remove") {
      return rule.match_key;
    }
    if (rule.action === "replace") {
      const target = rule.match_key ? `${rule.match_key}: ` : "";
      return `${target}${oldPattern} → ${val}`;
    }
    return `${rule.match_key}=${val}`;
  }

  // Body rules
  if (rule.action === "remove") {
    if (!rule.match_pattern) return "(清空正文)";
    return rule.match_mode === "regex" ? `/${rule.match_pattern}/` : rule.match_pattern;
  }
  if (rule.action === "replace") {
    const pattern = rule.match_mode === "regex" ? `/${rule.match_pattern}/` : rule.match_pattern;
    return `${pattern} → ${val}`;
  }
  return val || "(空)";
}

/**
 * Clears fields that are unused for the current section/action so hidden inputs
 * never submit stale credentials or regexes to the server.
 */
export function sanitizeRewriteRuleFields<
  T extends Pick<
    ProxyRewriteRuleInput,
    "section" | "action" | "match_key" | "match_mode" | "match_pattern" | "replace_value"
  >,
>(input: T): T {
  const isBody = input.section === "request_body" || input.section === "response_body";
  const next = { ...input };
  if (isBody) {
    next.match_key = "";
  }
  if (next.action === "remove") {
    next.replace_value = "";
    if (!isBody) {
      next.match_pattern = "";
      next.match_mode = "string";
    }
  } else if (next.action === "set" || next.action === "add") {
    next.match_pattern = "";
    next.match_mode = "string";
  }
  return next;
}

export interface RewriteRuleDirtyFlags {
  matchPattern: boolean;
  replaceValue: boolean;
}

export interface RewriteRuleSecretFormState {
  form: ProxyRewriteRuleInput;
  showSecret: boolean;
  revealing: boolean;
  secretLoaded: boolean;
  dirty: RewriteRuleDirtyFlags;
}

export interface RewriteRuleSecretTransition extends RewriteRuleSecretFormState {
  invalidatedReveal: boolean;
}

/**
 * Transitions the drawer form when `match_key` changes.
 * Switching from a sensitive field (or one with loaded secrets) to a plain field
 * immediately clears loaded/entered secret values and resets reveal/dirty state
 * so old credentials are never displayed in plain text or submitted.
 */
export function applyRewriteRuleKeyChange(
  state: RewriteRuleSecretFormState,
  nextKey: string,
): RewriteRuleSecretTransition {
  const wasSensitive = isSensitiveRewriteKey(state.form.section, state.form.match_key);
  const nextSensitive = isSensitiveRewriteKey(state.form.section, nextKey);
  if (!nextSensitive) {
    const shouldClearSecret = wasSensitive || state.secretLoaded;
    return {
      form: shouldClearSecret
        ? { ...state.form, match_key: nextKey, match_pattern: "", replace_value: "" }
        : { ...state.form, match_key: nextKey },
      showSecret: false,
      revealing: false,
      secretLoaded: false,
      dirty: shouldClearSecret ? { matchPattern: false, replaceValue: false } : state.dirty,
      invalidatedReveal: true,
    };
  }
  return {
    ...state,
    form: { ...state.form, match_key: nextKey },
    invalidatedReveal: false,
  };
}

/**
 * Transitions the drawer form when `section` changes.
 * Clears unused fields and wipes loaded or sensitive values when leaving a
 * sensitive field or changing sections after loading a stored secret.
 */
export function applyRewriteRuleSectionChange(
  state: RewriteRuleSecretFormState,
  nextSection: ProxyRewriteSection,
): RewriteRuleSecretTransition {
  const wasSensitive = isSensitiveRewriteKey(state.form.section, state.form.match_key);
  const sanitized = sanitizeRewriteRuleFields({ ...state.form, section: nextSection });
  const nextSensitive = isSensitiveRewriteKey(sanitized.section, sanitized.match_key);
  const shouldClearSecret =
    ((wasSensitive || state.secretLoaded) && !nextSensitive) ||
    (state.secretLoaded && state.form.section !== nextSection);
  return {
    form: shouldClearSecret ? { ...sanitized, match_pattern: "", replace_value: "" } : sanitized,
    showSecret: false,
    revealing: false,
    secretLoaded: false,
    dirty: shouldClearSecret ? { matchPattern: false, replaceValue: false } : state.dirty,
    invalidatedReveal: true,
  };
}

/**
 * Builds the PUT payload when editing an existing rule. Untouched redacted
 * secret fields are omitted so the server preserves stored credentials when the
 * user edits unrelated fields (name, scope, priority, methods, enabled).
 */
export function buildRewriteRuleUpdatePayload(
  form: ProxyRewriteRuleInput,
  editing: ProxyRewriteRule | null,
  dirty: RewriteRuleDirtyFlags,
  defaultPriority = 10,
): ProxyRewriteRuleUpdateInput {
  const sanitized = sanitizeRewriteRuleFields({
    ...form,
    name: form.name.trim(),
    scope_pattern: form.scope_pattern.trim(),
    match_key: form.match_key.trim(),
    priority: Number.isFinite(form.priority) && form.priority > 0 ? Math.floor(form.priority) : defaultPriority,
  });

  if (!editing || !isSensitiveRewriteRule(editing)) {
    return sanitized;
  }

  if (editing.section !== sanitized.section || !isSensitiveRewriteKey(sanitized.section, sanitized.match_key)) {
    return {
      ...sanitized,
      match_pattern: dirty.matchPattern ? sanitized.match_pattern : "",
      replace_value: dirty.replaceValue ? sanitized.replace_value : "",
    };
  }

  const payload: ProxyRewriteRuleUpdateInput = { ...sanitized };
  if (!dirty.replaceValue && editing.has_replace_value && sanitized.action !== "remove") {
    delete payload.replace_value;
  }
  if (!dirty.matchPattern && editing.has_match_pattern && sanitized.action === "replace") {
    delete payload.match_pattern;
  }
  return payload;
}

export interface RevealRequestGuard {
  /** Starts a new reveal request and returns its unique token. */
  begin(): number;
  /** Returns true only while the token matches the active reveal session. */
  isCurrent(token: number): boolean;
  /** Invalidates any in-flight reveal request (on close, switch, reopen, or unmount). */
  invalidate(): void;
}

export function createRevealRequestGuard(): RevealRequestGuard {
  let activeToken = 0;
  return {
    begin() {
      activeToken += 1;
      return activeToken;
    },
    isCurrent(token: number) {
      return token === activeToken;
    },
    invalidate() {
      activeToken += 1;
    },
  };
}

export interface DraftVisibilityState<T> {
  trackedValue: T[];
  keys: string[];
  revealed: Set<string>;
}

let draftRowKeySeq = 1;

function nextDraftRowKey(): string {
  return `draft-row-${draftRowKeySeq++}`;
}

export function createDraftVisibilityState<T>(value: T[]): DraftVisibilityState<T> {
  return {
    trackedValue: value,
    keys: value.map(() => nextDraftRowKey()),
    revealed: new Set(),
  };
}

export function syncDraftVisibilityState<T>(state: DraftVisibilityState<T>, value: T[]): DraftVisibilityState<T> {
  if (state.trackedValue === value && state.keys.length === value.length) {
    return state;
  }
  return createDraftVisibilityState(value);
}

export function addDraftVisibilityRow<T>(state: DraftVisibilityState<T>, nextValue: T[]): DraftVisibilityState<T> {
  return {
    trackedValue: nextValue,
    keys: [...state.keys, nextDraftRowKey()],
    revealed: new Set(state.revealed),
  };
}

export function removeDraftVisibilityRow<T>(
  state: DraftVisibilityState<T>,
  index: number,
  nextValue: T[],
): DraftVisibilityState<T> {
  const removedKey = state.keys[index];
  const nextRevealed = new Set(state.revealed);
  if (removedKey) {
    nextRevealed.delete(removedKey);
  }
  return {
    trackedValue: nextValue,
    keys: state.keys.filter((_, idx) => idx !== index),
    revealed: nextRevealed,
  };
}

export function updateDraftVisibilityValue<T>(state: DraftVisibilityState<T>, nextValue: T[]): DraftVisibilityState<T> {
  return {
    trackedValue: nextValue,
    keys: state.keys,
    revealed: state.revealed,
  };
}

export function toggleDraftVisibilityRow<T>(state: DraftVisibilityState<T>, rowKey: string): DraftVisibilityState<T> {
  const nextRevealed = new Set(state.revealed);
  if (nextRevealed.has(rowKey)) {
    nextRevealed.delete(rowKey);
  } else {
    nextRevealed.add(rowKey);
  }
  return {
    ...state,
    revealed: nextRevealed,
  };
}

export function inferScopeType(pattern: string, current: ProxyRewriteScopeType): ProxyRewriteScopeType {
  const trimmed = pattern.trim();
  if (!trimmed) return current;
  if (trimmed.startsWith("*.")) return "wildcard_host";
  if (trimmed.startsWith("^") || trimmed.includes("://") || /[()[\]|\\]/.test(trimmed)) return "url_regex";
  return current === "url_regex" ? "url_regex" : "exact_host";
}

export function validateRewriteRuleClient(input: ProxyRewriteRuleInput): string | null {
  const scope = input.scope_pattern.trim();
  if (!scope) {
    return "必须指定作用范围 (Host / URL 正则)";
  }
  if (input.scope_type === "exact_host") {
    if (/[\s/*]/.test(scope) || scope.includes("://")) {
      return "精确域名请填写纯主机名或 host:port（不含协议、路径或通配符）";
    }
  } else if (input.scope_type === "wildcard_host") {
    if (!scope.startsWith("*.") || scope.length <= 2 || scope.slice(2).includes("*")) {
      return "通配子域必须以 *. 开头，例如 *.acme.com";
    }
  } else if (input.scope_type === "url_regex") {
    try {
      new RegExp(scope);
    } catch {
      return "URL 正则表达式语法无效";
    }
  }

  if (input.match_mode === "regex" && input.match_pattern) {
    try {
      new RegExp(input.match_pattern);
    } catch {
      return "匹配正则表达式语法无效";
    }
  }

  const key = input.match_key.trim();
  if (input.section === "request_header" || input.section === "response_header") {
    if (key && /[\s:]/.test(key)) {
      return "Header 名称不能包含空格或冒号";
    }
    if (input.action !== "replace" && !key) {
      return "请填写 Header 名称";
    }
    if (input.action === "replace" && !key && !input.match_pattern) {
      return "Header 替换动作必须填写 Header 名称或匹配内容";
    }
  } else if (input.section === "request_query") {
    if (input.action !== "replace" && !key) {
      return "请填写查询参数名";
    }
    if (input.action === "replace" && !key && !input.match_pattern) {
      return "查询参数替换动作必须填写参数名或匹配内容";
    }
  } else if (input.action === "replace" && !input.match_pattern) {
    return "正文替换动作必须填写匹配内容";
  }

  return null;
}
