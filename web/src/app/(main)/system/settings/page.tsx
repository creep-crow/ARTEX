"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  ArrowRightIcon,
  ClockIcon,
  CpuIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PermissionNotice } from "@/components/permissions/permission-guard";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { formatRoleLabel } from "@/lib/auth";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import { DEFAULT_FINDING_SLA_POLICY } from "@/lib/finding-sla";
import type { FindingSLAPolicy, Settings } from "@/lib/types";

import { AppearanceCard } from "./_components/appearance-card";
import { UpdateCard } from "./_components/update-card";

export default function SystemSettingsPage() {
  const { role, loading: userLoading, can } = useCurrentUser();
  const canWriteSettings = !userLoading && can("settings.write");
  const canManageRewriteRules = !userLoading && can("traffic.rewrite_rules.write");
  const isReadOnly = !userLoading && !canWriteSettings;

  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [activeRewriteRules, setActiveRewriteRules] = React.useState(0);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 漏洞修复 SLA 策略（天）。
  const [slaPolicy, setSlaPolicy] = React.useState<{
    critical: string;
    high: string;
    medium: string;
    low: string;
  }>({
    critical: String(DEFAULT_FINDING_SLA_POLICY.critical),
    high: String(DEFAULT_FINDING_SLA_POLICY.high),
    medium: String(DEFAULT_FINDING_SLA_POLICY.medium),
    low: String(DEFAULT_FINDING_SLA_POLICY.low),
  });
  const [savingSLAPolicy, setSavingSLAPolicy] = React.useState(false);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  const applySLAPolicy = React.useCallback((p?: FindingSLAPolicy | null) => {
    if (!p) return;
    setSlaPolicy({
      critical: String(p.critical),
      high: String(p.high),
      medium: String(p.medium),
      low: String(p.low),
    });
  }, []);

  const apply = React.useCallback(
    (s: Settings) => {
      setTrafficCapture(!!s.traffic_capture);
      setActiveRewriteRules(s.active_rewrite_rules ?? 0);
      setAgentTrafficBinding(!!s.agent_traffic_binding);
      setWebSearch(!!s.web_search_enabled);
      setBackend(s.web_search_backend || "ddgs");
      setBraveKeySet(!!s.brave_key_set);
      setTavilyKeySet(!!s.tavily_key_set);
      setProxyInput(s.web_search_proxy ?? "");
      setGlobalProxyInput(s.global_proxy ?? "");
      setPyInterp(s.python_interpreter ?? "");
      setWorkers(String(s.workers ?? 3));
      setInjectPlanner(s.constraints_inject_planner !== false);
      setInjectWorker(s.constraints_inject_worker !== false);
      setNoaCompaction(!!s.noa_compaction);
      if (s.finding_sla_days) applySLAPolicy(s.finding_sla_days);
    },
    [applySLAPolicy],
  );

  const saveSLAPolicy = () => {
    if (!canWriteSettings) return;
    const next: FindingSLAPolicy = {
      critical: Number(slaPolicy.critical),
      high: Number(slaPolicy.high),
      medium: Number(slaPolicy.medium),
      low: Number(slaPolicy.low),
    };
    if (
      !Number.isInteger(next.critical) ||
      next.critical <= 0 ||
      !Number.isInteger(next.high) ||
      next.high <= 0 ||
      !Number.isInteger(next.medium) ||
      next.medium <= 0 ||
      !Number.isInteger(next.low) ||
      next.low <= 0
    ) {
      toast.error("各严重等级的 SLA 天数必须是大于 0 的整数");
      return;
    }
    setSavingSLAPolicy(true);
    api
      .updateFindingSLAPolicy(next)
      .then((saved) => {
        applySLAPolicy(saved);
        toast.success("已保存漏洞修复 SLA 策略");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingSLAPolicy(false));
  };

  const saveWorkers = () => {
    if (!canWriteSettings) return;
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    if (!canWriteSettings) return;
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    if (!canWriteSettings) return;
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch((e) => toast.error("检测失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    api
      .findingSLAPolicy()
      .then(applySLAPolicy)
      .catch(() => undefined);
  }, [apply, applySLAPolicy]);

  const toggleTraffic = (v: boolean) => {
    if (!canWriteSettings) return;
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch((e) => {
        setTrafficCapture(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    if (!canWriteSettings) return;
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch((e) => {
        setInjectPlanner(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    if (!canWriteSettings) return;
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    if (!canWriteSettings) return;
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch((e) => {
        setInjectWorker(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const toggleNoaCompaction = (v: boolean) => {
    if (!canWriteSettings) return;
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启智能长对话压缩（对之后启动的运行生效）" : "已关闭智能长对话压缩（恢复默认压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    if (!canWriteSettings) return;
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    if (!canWriteSettings) return;
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    if (!canWriteSettings) return;
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    if (!canWriteSettings) return;
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "已保存出口代理" : "已清除出口代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    if (!canWriteSettings) return;
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    if (!canWriteSettings) return;
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error("搜索测试失败：" + (r.error || "未知错误"));
      })
      .catch((e) => toast.error("搜索测试失败：" + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;
  const globalDisabled = !loaded || !canWriteSettings;

  return (
    <div className="flex flex-1 flex-col gap-5 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">系统配置</h1>
        <p className="text-muted-foreground text-sm">全局运行时开关</p>
      </div>

      {isReadOnly ? (
        <PermissionNotice
          variant="banner"
          description={`当前角色为${formatRoleLabel(role)}，全局运行时配置为只读，如需修改请联系管理员。`}
        />
      ) : null}

      <section className="flex flex-col gap-3">
        <h2 className="font-semibold text-base tracking-tight">个人本地偏好</h2>
        <div className="grid grid-cols-1 gap-4 md:gap-6 lg:grid-cols-2">
          <AppearanceCard className="h-full" />
          <Card className="h-full">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <KeyboardIcon className="size-4" />
                会话输入框发送键位
              </CardTitle>
              <CardDescription>
                对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。
                <br />
                该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-4">
              <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
                发送方式
              </Label>
              <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
                <SelectTrigger id="chat-send-mode" className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CHAT_SEND_MODE_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </CardContent>
          </Card>
        </div>
      </section>

      <section className="flex flex-col gap-3">
        <h2 className="font-semibold text-base tracking-tight">
          {isReadOnly ? "全局运行时配置 · 只读" : "全局运行时配置"}
        </h2>

        {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
            的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
            多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
            column-gap 只管列间距，行间距要由子元素自己给。 */}
        <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
          <UpdateCard />

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <RadioTowerIcon className="size-4" />
                流量捕获
              </CardTitle>
              <CardDescription>
                开启后，所有 Agent 的 HTTP 流量经记录代理全量落库，并向 Agent 注入 traffic_search / traffic_get
                工具与代理配置（提示词含代理说明）。
                <br />
                关闭（默认）时不记录任何流量：Agent
                <b>不会</b>拿到代理配置与流量工具，提示词也<b>不含</b>代理相关内容。切换后会即时重建 Agent 生效。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
                  {trafficCapture ? "已开启 · 正在记录流量并注入代理" : "已关闭 · 不记录、不注入代理"}
                </Label>
                <Switch
                  id="traffic-capture"
                  checked={trafficCapture}
                  disabled={globalDisabled || saving}
                  onCheckedChange={toggleTraffic}
                />
              </div>

              {!trafficCapture && activeRewriteRules > 0 ? (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs"
                >
                  <div className="flex items-start gap-2">
                    <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                    <span className="text-amber-900 dark:text-amber-200">
                      已有 <b>{activeRewriteRules}</b> 条代理替换规则处于启用状态，但流量捕获关闭时规则不会生效。
                    </span>
                  </div>
                  {canWriteSettings ? (
                    <Button
                      type="button"
                      size="xs"
                      disabled={globalDisabled || saving}
                      onClick={() => toggleTraffic(true)}
                    >
                      立即开启
                    </Button>
                  ) : null}
                </div>
              ) : null}

              <div className="flex items-center justify-between gap-3 border-t pt-3 text-xs">
                <span className="text-muted-foreground">
                  代理 Match &amp; Replace 替换规则 · 当前启用{" "}
                  <span className="font-mono font-medium text-foreground tabular-nums">{activeRewriteRules}</span> 条
                </span>
                <Button variant="outline" size="xs" asChild>
                  <Link href="/function/traffic?tab=rules">
                    {canManageRewriteRules ? "管理替换规则" : "查看替换规则"}
                    <ArrowRightIcon className="size-3" />
                  </Link>
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <RadioTowerIcon className="size-4" />
                Agent 自动绑定流量
              </CardTitle>
              <CardDescription id="agent-traffic-binding-description">
                默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。
                <b>查阅数据包及额外的工具调用会增加 Token 消耗。</b>
                <br />
                TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮
                Agent 生效；关闭后会立即拒绝新的自动绑定。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-4">
              <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
                {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
              </Label>
              <Switch
                id="agent-traffic-binding"
                aria-describedby="agent-traffic-binding-description"
                checked={agentTrafficBinding}
                disabled={globalDisabled || saving}
                onCheckedChange={toggleAgentTrafficBinding}
              />
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ClockIcon className="size-4" />
                漏洞修复 SLA 策略
              </CardTitle>
              <CardDescription>
                按严重等级配置默认修复期限（天）。新发现入库或严重等级变更时自动按此策略计算截止时间；单条漏洞可在详情页手动覆盖。
                {isReadOnly ? " 当前角色仅可查看，修改需管理员权限。" : null}
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {(
                  [
                    ["critical", "严重（天）"],
                    ["high", "高危（天）"],
                    ["medium", "中危（天）"],
                    ["low", "低危（天）"],
                  ] as const
                ).map(([key, label]) => (
                  <div key={key} className="flex flex-col gap-1">
                    <Label htmlFor={`sla-policy-${key}`} className="text-xs text-muted-foreground">
                      {label}
                    </Label>
                    <Input
                      id={`sla-policy-${key}`}
                      type="number"
                      min={1}
                      max={3650}
                      className="font-mono text-sm"
                      value={slaPolicy[key]}
                      disabled={globalDisabled || savingSLAPolicy}
                      onChange={(e) => setSlaPolicy((cur) => ({ ...cur, [key]: e.target.value }))}
                    />
                  </div>
                ))}
              </div>
              {canWriteSettings ? (
                <div className="flex justify-end">
                  <Button type="button" onClick={saveSLAPolicy} disabled={globalDisabled || savingSLAPolicy}>
                    {savingSLAPolicy ? "保存中…" : "保存 SLA 策略"}
                  </Button>
                </div>
              ) : null}
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <RadioTowerIcon className="size-4" />
                全局代理
              </CardTitle>
              <CardDescription>
                所有 Agent 的<b>目标流量</b>经此代理出网（隐藏源 IP / 走跳板）。支持 <b>http / https / socks5</b>，可带{" "}
                <code>user:pass</code> 认证。留空=直连。
                <br />
                开启<b>流量捕获</b>时，它作为记录代理的<b>上游</b>
                （流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入 Agent 的 bash / WebFetch
                出网。与网络搜索代理、LLM 代理相互独立。
                <br />
                <b>提示</b>：socks5 在<b>关闭捕获</b>时依赖各命令行工具对 <code>ALL_PROXY</code> 的支持（curl
                可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
                亲自拨号，工具无感知、稳定生效。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
                代理地址
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="global-proxy"
                  autoComplete="off"
                  placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                  value={globalProxyInput}
                  disabled={globalDisabled || savingGlobalProxy}
                  onChange={(e) => setGlobalProxyInput(e.target.value)}
                />
                <Button type="button" onClick={saveGlobalProxy} disabled={globalDisabled || savingGlobalProxy}>
                  保存
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                {globalProxyInput.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
              </p>
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldAlertIcon className="size-4" />
                操作约束注入
              </CardTitle>
              <CardDescription>
                开启后，系统会将每个任务在总览「操作约束」中配置的允许 /
                禁止规则自动生效到对应阶段，用于限定测试边界（如「仅测当前端口」「禁止爆破」）。
                <br />
                可分别控制应用于 <b>规划阶段</b> 与 <b>执行阶段</b>
                ，默认均开启。切换即时生效（下一轮读取），关闭后对应阶段不再应用这些约束。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                  应用于规划阶段{injectPlanner ? " · 已开启" : " · 已关闭"}
                </Label>
                <Switch
                  id="inject-planner"
                  checked={injectPlanner}
                  disabled={globalDisabled}
                  onCheckedChange={toggleInjectPlanner}
                />
              </div>
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                  应用于执行阶段{injectWorker ? " · 已开启" : " · 已关闭"}
                </Label>
                <Switch
                  id="inject-worker"
                  checked={injectWorker}
                  disabled={globalDisabled}
                  onCheckedChange={toggleInjectWorker}
                />
              </div>
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <FlaskConicalIcon className="size-4" />
                实验功能
              </CardTitle>
              <CardDescription>
                尚在验证中的功能，默认关闭。启用后可能影响任务执行行为或稳定性，请在了解影响后开启。
                <br />
                <b>智能长对话压缩</b>：由模型主动总结并压缩较长的测试与对话历史，替代默认压缩策略。开启后适用于
                <b>规划阶段 / 执行阶段 / 任务助手 / 对话</b>，压缩前的完整原文会归档到任务工作目录下便于回溯。
                切换即时生效（对之后启动的运行生效），关闭后立即恢复默认压缩。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-4">
              <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
                智能长对话压缩{noaCompaction ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="noa-compaction"
                checked={noaCompaction}
                disabled={globalDisabled}
                onCheckedChange={toggleNoaCompaction}
              />
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <SearchIcon className="size-4" />
                网络搜索
              </CardTitle>
              <CardDescription>
                这是网络搜索的<b>总开关 + 来源配置</b>。开启后，才能在<b>每个 Agent 的配置</b>里单独选择是否启用
                <b>web_search</b>（仅返回标题/链接/摘要，不抓取正文；抓取由 WebFetch 负责）。网络搜索<b>不走</b>
                记录代理，独立于流量捕获。
                <br />
                来源可选 <b>DuckDuckGo（ddgs）</b>（无需 Key）、<b>Brave（免费版）</b>（需填写 Brave API Key）、{" "}
                <b>Tavily</b>（需填写 Tavily API Key）或 <b>DeepSeek</b>（复用当前 LLM 配置）。总开关关闭时，各 Agent
                的网络搜索开关不可用。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                  {webSearch ? "总开关已开启 · 可在各 Agent 配置里单独启用" : "已关闭 · 各 Agent 无法启用网络搜索"}
                </Label>
                <Switch
                  id="web-search"
                  checked={webSearch}
                  disabled={globalDisabled || saving}
                  onCheckedChange={(v) => {
                    if (!canWriteSettings) return;
                    setWebSearch(v); // optimistic
                    saveWebSearch({ web_search_enabled: v });
                  }}
                />
              </div>

              {webSearch && (
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="web-search-backend" className="text-sm font-normal text-muted-foreground">
                    搜索来源
                  </Label>
                  <Select
                    value={backend}
                    disabled={globalDisabled || saving}
                    onValueChange={(v) => {
                      if (!canWriteSettings) return;
                      setBackend(v); // optimistic
                      saveWebSearch({ web_search_backend: v });
                    }}
                  >
                    <SelectTrigger id="web-search-backend" className="w-48 shrink-0">
                      <SelectValue placeholder="选择来源" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                      <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                      <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                      <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}

              {webSearch && backend === "deepseek" && (
                <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                  <p className="text-sm font-medium">DeepSeek 官方联网搜索</p>
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    该来源直接复用<b>当前激活的 LLM 配置</b>。因此它
                    <b>仅支持 DeepSeek 官方模型</b>，且该配置<b>必须使用 anthropic 协议</b>
                    ——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。
                  </p>
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    与其它来源不同，搜索由 <b>DeepSeek 服务端执行</b>：每次搜索会额外消耗一次模型调用（产生 Token
                    费用），搜索请求<b>不经过上面的出口代理</b>，也<b>不计入流量留痕</b>；返回结果<b>只有标题和链接</b>
                    （无摘要），需要正文时由 WebFetch 抓取。
                  </p>
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。
                  </p>
                </div>
              )}

              {webSearch && backend === "brave-free" && (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                    Brave Search API Key
                    {braveKeySet && <span className="ml-2 text-xs text-status-success-foreground">已配置</span>}
                  </Label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="brave-key"
                      type="password"
                      autoComplete="off"
                      placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                      value={braveKeyInput}
                      disabled={globalDisabled || savingKey}
                      onChange={(e) => setBraveKeyInput(e.target.value)}
                    />
                    <Button
                      type="button"
                      onClick={saveBraveKey}
                      disabled={globalDisabled || savingKey || braveKeyInput.trim() === ""}
                    >
                      保存
                    </Button>
                  </div>
                  {braveNeedsKey && (
                    <p className="text-xs text-status-warning-foreground">
                      已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                    </p>
                  )}
                  <p className="text-muted-foreground text-xs">
                    免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。
                  </p>
                </div>
              )}

              {webSearch && backend === "tavily" && (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                    Tavily Search API Key
                    {tavilyKeySet && <span className="ml-2 text-xs text-status-success-foreground">已配置</span>}
                  </Label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="tavily-key"
                      type="password"
                      autoComplete="off"
                      placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                      value={tavilyKeyInput}
                      disabled={globalDisabled || savingTavilyKey}
                      onChange={(e) => setTavilyKeyInput(e.target.value)}
                    />
                    <Button
                      type="button"
                      onClick={saveTavilyKey}
                      disabled={globalDisabled || savingTavilyKey || tavilyKeyInput.trim() === ""}
                    >
                      保存
                    </Button>
                  </div>
                  {webSearch && backend === "tavily" && !tavilyKeySet && (
                    <p className="text-xs text-status-warning-foreground">
                      已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                    </p>
                  )}
                  <p className="text-muted-foreground text-xs">前往 https://tavily.com 注册并获取 API Key。</p>
                </div>
              )}

              {webSearch && (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                    出口代理（可选）
                  </Label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="ws-proxy"
                      autoComplete="off"
                      placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                      value={proxyInput}
                      disabled={globalDisabled || savingProxy}
                      onChange={(e) => setProxyInput(e.target.value)}
                    />
                    <Button type="button" onClick={saveProxy} disabled={globalDisabled || savingProxy}>
                      保存
                    </Button>
                  </div>
                  <p className="text-muted-foreground text-xs">
                    独立出口代理，仅用于访问搜索端点（VPN/SOCKS 等）。与记录流量的 MITM
                    代理无关；网络不通时经此代理访问。
                  </p>
                </div>
              )}

              {webSearch && (
                <div className="flex items-center justify-between gap-4 border-t pt-4">
                  <p className="text-muted-foreground text-xs">
                    用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={runTest}
                    disabled={globalDisabled || testing}
                    className="shrink-0"
                  >
                    {testing ? "测试中…" : "测试搜索"}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <RadioTowerIcon className="size-4" />
                自定义脚本 · Python 解释器
              </CardTitle>
              <CardDescription>
                自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
                特定版本的绝对路径，留空则运行时自动检测。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <Input
                  className="font-mono text-sm"
                  aria-label="Python 解释器路径"
                  placeholder="/usr/bin/python3（留空=自动检测）"
                  value={pyInterp}
                  disabled={globalDisabled || saving}
                  onChange={(e) => setPyInterp(e.target.value)}
                />
                <Button variant="outline" onClick={detectPython} disabled={globalDisabled || saving}>
                  重新检测
                </Button>
                <Button onClick={savePython} disabled={globalDisabled || saving}>
                  保存
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card className="mb-4 break-inside-avoid md:mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <CpuIcon className="size-4" />
                工作并发 · Work Agent 数
              </CardTitle>
              <CardDescription>
                每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后
                <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <Input
                  type="number"
                  min={1}
                  className="w-32 font-mono text-sm"
                  aria-label="工作并发 Work Agent 数"
                  placeholder="3"
                  value={workers}
                  disabled={globalDisabled || savingWorkers}
                  onChange={(e) => setWorkers(e.target.value)}
                />
                <Button onClick={saveWorkers} disabled={globalDisabled || savingWorkers}>
                  保存
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      </section>
    </div>
  );
}
