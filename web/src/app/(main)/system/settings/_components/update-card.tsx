"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  DownloadIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { useConfirm } from "@/components/confirm-dialog-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api, sseUrl } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { UpdateCheck, UpdateProgress } from "@/lib/types";
import { createUpdateLifecycle, type UpdateStreamLike } from "@/lib/update-lifecycle";

export function UpdateCard() {
  const { can, loading: userLoading } = useCurrentUser();
  const canReadUpdates = !userLoading && can("updates.read");
  const canWriteUpdates = !userLoading && can("updates.write");
  const confirm = useConfirm();
  const [info, setInfo] = React.useState<UpdateCheck | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [progress, setProgress] = React.useState<UpdateProgress | null>(null);
  // 与 progress 分开：暂存完成后进程就没了，SSE 会断，此时要切到轮询 /api/health。
  const [restarting, setRestarting] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const streamRef = React.useRef<UpdateStreamLike | null>(null);
  const abortControllerRef = React.useRef<AbortController | null>(null);
  const activeRunIdRef = React.useRef(0);
  const mountedRef = React.useRef(true);

  const lifecycle = React.useMemo(
    () =>
      createUpdateLifecycle({
        streamRef,
        abortRef: abortControllerRef,
        activeRunIdRef,
        mountedRef,
        streamUrl: () => sseUrl("/api/update/stream"),
        applyUpdate: () => api.applyUpdate(),
        rollbackUpdate: () => api.rollbackUpdate(),
        createEventSource: (url) => new EventSource(url),
        setBusy,
        setRestarting,
        setProgress,
        onSuccess: (msg) => toast.success(msg),
        onError: (msg) => toast.error(msg),
        reloadFn: () => window.location.reload(),
      }),
    [],
  );

  // 组件卸载时立刻关闭 SSE 流并中止 /api/health 轮询，防止连接泄漏和跨页强制刷新。
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      lifecycle.dispose();
    };
  }, [lifecycle]);

  // quiet 同时决定要不要绕过后端缓存：进页面时的自动检查用缓存（顶栏刚查过），
  // 用户手动点「检查更新」则强制回源，否则刚发布的版本要等缓存过期才看得到。
  const check = React.useCallback(
    (quiet = false) => {
      if (!canReadUpdates) return;
      setChecking(true);
      api
        .checkUpdate(!quiet)
        .then((r) => {
          if (!mountedRef.current) return;
          setInfo(r);
          if (quiet && r.current && typeof EventSource !== "undefined") {
            lifecycle.attachIfActive(r.current);
          }
          if (!quiet) {
            if (r.error) toast.error("检查更新失败：" + r.error);
            else if (r.has_update) toast.success(`发现新版本 ${r.latest}`);
            else if (r.comparable) toast.success("当前已是最新版本");
          }
        })
        .catch((e) => {
          if (!mountedRef.current) return;
          if (!quiet) toast.error("检查更新失败：" + (e as Error).message);
        })
        .finally(() => {
          if (mountedRef.current) setChecking(false);
        });
    },
    [canReadUpdates, lifecycle],
  );

  React.useEffect(() => {
    if (!canReadUpdates) {
      setChecking(false);
      return;
    }
    check(true);
  }, [canReadUpdates, check]);

  const doUpdate = async () => {
    if (!info) return;
    const from = info.current;
    const impacts = ["更新会重启程序，正在运行的任务会被中断。"];
    if (info.mode === "docker") {
      impacts.push(
        "容器内更新只替换程序本身，不会更新镜像里的 playwright / nmap 等工具链；若新版本依赖新工具，请改用 docker compose pull。",
      );
    }
    const ok = await confirm({
      title: `更新 ARTEX 到 ${info.latest}？`,
      description: "即将下载并安装新版本，校验通过后自动重启服务。",
      impacts,
      confirmLabel: "确认更新",
      variant: "default",
    });
    if (!ok) return;

    void lifecycle.startUpdate(from);
  };

  const doRollback = async () => {
    if (!info) return;
    const ok = await confirm({
      title: "回滚到上一版本？",
      description: "即将恢复上一版本的程序备份并重启服务。",
      impacts: ["程序会重启，正在运行的任务会被中断。", "数据库结构不会回退，旧版本可能无法识别新版写入的数据。"],
      confirmLabel: "确认回滚",
      variant: "destructive",
    });
    if (!ok) return;
    void lifecycle.startRollback(info.current);
  };

  const phase = progress?.phase;
  const showProgress = busy || restarting;
  // 只有下载阶段拿得到真实百分比（按 Content-Length 算）。校验/解压/等待重启都是
  // 时长不可知的阶段，进度条填满并加个脉冲动画表示"在忙但说不准还要多久"。
  const downloading = !restarting && phase === "downloading";
  const pct = downloading ? Math.max(progress?.percent ?? 0, 0) : 100;

  if (!canReadUpdates) {
    return null;
  }

  return (
    // 设置页是多列瀑布流布局，卡片自己负责行间距并禁止跨列断开（见 page.tsx 的注释）。
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <DownloadIcon className="size-4" />
          版本与更新
        </CardTitle>
        <CardDescription>从 GitHub 检查并安装新版本。更新会重启程序，正在运行的任务会被中断。</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">当前版本</span>
          <Badge variant="secondary" className="font-mono">
            {info?.current ?? "…"}
          </Badge>
          {info && (
            <>
              <Badge variant="outline" className="font-mono">
                {info.os}/{info.arch}
              </Badge>
              <Badge variant="outline">{info.mode === "docker" ? "Docker" : "独立程序"}</Badge>
            </>
          )}
          {info?.latest && (
            <>
              <span className="text-muted-foreground">最新版本</span>
              <Badge variant={info.has_update ? "default" : "secondary"} className="font-mono">
                {info.latest}
              </Badge>
            </>
          )}
          {info?.html_url && (
            <a
              href={info.html_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-xs text-muted-foreground underline-offset-4 hover:underline"
            >
              更新日志 <ExternalLinkIcon className="size-3" />
            </a>
          )}
        </div>

        {info?.boot_notice && (
          <p className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-400">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {info.boot_notice}
          </p>
        )}

        {info?.error && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            无法连接 GitHub：{info.error}
            {"　"}可在上方配置全局代理后重试。
          </p>
        )}

        {info && !info.comparable && info.reason && <p className="text-xs text-muted-foreground">{info.reason}</p>}

        {info?.has_update && info.asset_available === false && (
          <p className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {info.latest} 没有提供 {info.os}/{info.arch} 的发布包（缺少 {info.asset}），无法自动更新。
          </p>
        )}

        {info?.has_update && info.asset_available !== false && (
          <p className="text-xs text-muted-foreground">
            将下载 <span className="font-mono">{info.asset}</span>
            {info.size ? `（${formatBytes(info.size, { maxUnit: "GB", zeroFallback: "" })}）` : ""}，校验 SHA256
            并冒烟测试后才会替换，失败自动保留当前版本。
          </p>
        )}

        {info && !info.has_update && info.comparable && !info.error && (
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <CheckCircle2Icon className="size-3.5 text-emerald-600" />
            当前已是最新版本。
          </p>
        )}

        {info?.mode === "docker" && info.has_update && (
          <p className="text-xs text-muted-foreground">
            Docker 下的更新只替换程序本身，不更新镜像里的 playwright / nmap 等工具链，且
            <span className="font-mono"> docker compose up -d </span>
            重建容器后会退回镜像自带的版本。需要连镜像一起升级请执行
            <span className="font-mono"> docker compose pull artex &amp;&amp; docker compose up -d artex</span>。
          </p>
        )}

        {showProgress && (
          <div className="space-y-1.5">
            <Progress
              value={pct}
              aria-label={restarting ? "重启并应用更新进度" : "更新下载进度"}
              className={downloading ? undefined : "animate-pulse"}
            />
            <p className="text-xs text-muted-foreground">
              {restarting ? "正在重启并应用新版本，请稍候（页面会自动刷新）…" : progress?.message}
            </p>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => check(false)} disabled={checking || busy || restarting}>
            <RefreshCwIcon className={checking ? "size-4 animate-spin" : "size-4"} />
            检查更新
          </Button>
          <Button
            size="sm"
            onClick={() => void doUpdate()}
            disabled={!canWriteUpdates || busy || restarting || !info?.has_update || info?.asset_available === false}
          >
            <DownloadIcon className="size-4" />
            {info?.has_update ? `更新到 ${info.latest}` : "立即更新"}
          </Button>
          {info?.has_backup && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => void doRollback()}
              disabled={!canWriteUpdates || busy || restarting}
            >
              <RotateCcwIcon className="size-4" />
              回滚到上一版本
            </Button>
          )}
        </div>

        <p className="text-xs text-muted-foreground">
          一键更新依赖守护脚本重启程序。请通过 <span className="font-mono">start.sh</span>（Windows 为
          <span className="font-mono"> start.bat</span>）启动 ARTEX；直接运行 artex 本体时，程序退出后不会被自动拉起。
        </p>
      </CardContent>
    </Card>
  );
}
