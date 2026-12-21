import type { UpdateProgress } from "./types.ts";

/** 等待新版本上线的最长时间。一次升级要经过三次进程启动（暂存 → 换装 → 新版），
 *  每次都是秒级，三分钟足够覆盖慢磁盘和 Docker 容器重建。 */
export const RESTART_TIMEOUT_MS = 180_000;
export const POLL_INTERVAL_MS = 2_000;
export const RELOAD_DELAY_MS = 800;
export const MAX_STREAM_RECONNECTS = 2;
export const STREAM_RECONNECT_DELAY_MS = 1_000;

export interface RefSlot<T> {
  current: T;
}

export interface UpdateStreamLike {
  onmessage: EventSource["onmessage"];
  onerror: EventSource["onerror"];
  close: () => void;
}

export type HealthProbeResult =
  | { status: "new_version"; version: string }
  | { status: "same_version" }
  | { status: "unreachable" }
  | { status: "aborted" };

/** 判断 SSE 事件是否属于早于当前活跃尝试的陈旧 run_id。 */
export function isStaleUpdateProgress(event: UpdateProgress, activeRunId: number): boolean {
  if (activeRunId <= 0) return false;
  return typeof event.run_id === "number" && event.run_id < activeRunId;
}

/** 生成用于判断进度是否推进的指纹，避免重连后服务端补发相同快照把重试计数清零。 */
function progressFingerprint(event: UpdateProgress): string {
  return JSON.stringify([
    event.run_id ?? 0,
    event.phase,
    event.percent,
    event.message,
    event.version ?? "",
    event.error ?? "",
  ]);
}

/** 可被 AbortSignal 中断的 sleep；正常结束返回 true，被中止返回 false。 */
export function abortableSleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** 探测 /api/health，用于 SSE 断开后的恢复判定。 */
export async function probeUpdateHealth(
  fromVersion: string,
  signal: AbortSignal,
  fetchFn: typeof fetch = fetch,
): Promise<HealthProbeResult> {
  if (signal.aborted) return { status: "aborted" };
  try {
    const r = await fetchFn("/api/health", { cache: "no-store", signal });
    if (signal.aborted) return { status: "aborted" };
    if (!r.ok) return { status: "unreachable" };
    const j = (await r.json()) as { version?: string };
    if (signal.aborted) return { status: "aborted" };
    if (j.version && j.version !== fromVersion) {
      return { status: "new_version", version: j.version };
    }
    return { status: "same_version" };
  } catch {
    if (signal.aborted) return { status: "aborted" };
    return { status: "unreachable" };
  }
}

export interface WaitForNewVersionOptions {
  fromVersion: string;
  signal: AbortSignal;
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number, signal?: AbortSignal) => Promise<boolean>;
  nowFn?: () => number;
  timeoutMs?: number;
  pollIntervalMs?: number;
  reloadDelayMs?: number;
  onNewVersion: (version: string) => void;
  onTimeout: () => void;
  reloadFn: () => void;
}

/** 轮询 /api/health 直到版本号变化，支持 AbortSignal 立即取消。 */
export async function waitForNewVersionLoop(
  opts: WaitForNewVersionOptions,
): Promise<"reloaded" | "aborted" | "timeout"> {
  const {
    fromVersion,
    signal,
    fetchFn = fetch,
    sleepFn = abortableSleep,
    nowFn = Date.now,
    timeoutMs = RESTART_TIMEOUT_MS,
    pollIntervalMs = POLL_INTERVAL_MS,
    reloadDelayMs = RELOAD_DELAY_MS,
    onNewVersion,
    onTimeout,
    reloadFn,
  } = opts;

  const deadline = nowFn() + timeoutMs;
  while (!signal.aborted && nowFn() < deadline) {
    const slept = await sleepFn(pollIntervalMs, signal);
    if (!slept || signal.aborted) return "aborted";

    const probe = await probeUpdateHealth(fromVersion, signal, fetchFn);
    if (probe.status === "aborted" || signal.aborted) return "aborted";
    if (probe.status === "new_version") {
      onNewVersion(probe.version);
      const waited = await sleepFn(reloadDelayMs, signal);
      if (!waited || signal.aborted) return "aborted";
      reloadFn();
      return "reloaded";
    }
  }

  if (signal.aborted) return "aborted";
  onTimeout();
  return "timeout";
}

export interface UpdateLifecycleDeps {
  streamRef: RefSlot<UpdateStreamLike | null>;
  abortRef: RefSlot<AbortController | null>;
  activeRunIdRef: RefSlot<number>;
  mountedRef: RefSlot<boolean>;
  streamUrl: string | (() => string);
  applyUpdate: () => Promise<{ ok: boolean; target: string; run_id?: number }>;
  rollbackUpdate: () => Promise<{ ok: boolean }>;
  createEventSource: (url: string) => UpdateStreamLike;
  setBusy: (busy: boolean) => void;
  setRestarting: (restarting: boolean) => void;
  setProgress: (progress: UpdateProgress | null) => void;
  onSuccess: (message: string) => void;
  onError: (message: string) => void;
  reloadFn: () => void;
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number, signal?: AbortSignal) => Promise<boolean>;
  nowFn?: () => number;
  restartTimeoutMs?: number;
  pollIntervalMs?: number;
  reloadDelayMs?: number;
  maxReconnects?: number;
  reconnectDelayMs?: number;
}

export interface UpdateLifecycleController {
  closeStream: () => void;
  abortPendingWork: () => void;
  dispose: () => void;
  waitForNewVersion: (fromVersion: string) => Promise<"reloaded" | "aborted" | "timeout">;
  openStream: (
    fromVersion: string,
    runId: number,
    options?: { passive?: boolean; reconnectAttempt?: number },
  ) => UpdateStreamLike | null;
  startUpdate: (fromVersion: string) => Promise<void>;
  startRollback: (fromVersion: string) => Promise<void>;
  attachIfActive: (fromVersion: string) => void;
}

export function createUpdateLifecycle(deps: UpdateLifecycleDeps): UpdateLifecycleController {
  const {
    streamRef,
    abortRef,
    activeRunIdRef,
    mountedRef,
    streamUrl,
    applyUpdate,
    rollbackUpdate,
    createEventSource,
    setBusy,
    setRestarting,
    setProgress,
    onSuccess,
    onError,
    reloadFn,
    fetchFn = fetch,
    sleepFn = abortableSleep,
    nowFn = Date.now,
    restartTimeoutMs = RESTART_TIMEOUT_MS,
    pollIntervalMs = POLL_INTERVAL_MS,
    reloadDelayMs = RELOAD_DELAY_MS,
    maxReconnects = MAX_STREAM_RECONNECTS,
    reconnectDelayMs = STREAM_RECONNECT_DELAY_MS,
  } = deps;

  let lastProgressFingerprint: string | null = null;

  const closeStream = () => {
    const es = streamRef.current;
    if (!es) return;
    streamRef.current = null;
    es.onmessage = null;
    es.onerror = null;
    es.close();
  };

  const abortPendingWork = () => {
    const ctrl = abortRef.current;
    if (!ctrl) return;
    abortRef.current = null;
    ctrl.abort();
  };

  const beginAbortScope = (): AbortController => {
    abortPendingWork();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    return ctrl;
  };

  const dispose = () => {
    mountedRef.current = false;
    lastProgressFingerprint = null;
    closeStream();
    abortPendingWork();
  };

  const waitForNewVersion = async (fromVersion: string): Promise<"reloaded" | "aborted" | "timeout"> => {
    if (!mountedRef.current) return "aborted";
    closeStream();
    const ctrl = beginAbortScope();
    setRestarting(true);

    const outcome = await waitForNewVersionLoop({
      fromVersion,
      signal: ctrl.signal,
      fetchFn,
      sleepFn,
      nowFn,
      timeoutMs: restartTimeoutMs,
      pollIntervalMs,
      reloadDelayMs,
      onNewVersion: (version) => {
        if (!mountedRef.current || ctrl.signal.aborted) return;
        onSuccess(`已更新到 ${version}，正在重新加载页面`);
      },
      onTimeout: () => {
        if (!mountedRef.current || ctrl.signal.aborted) return;
        setRestarting(false);
        setBusy(false);
        onError("等待服务重启超时。请检查后端日志，或确认 artex 是通过 start.sh / start.bat 启动的。");
      },
      reloadFn: () => {
        if (!mountedRef.current || ctrl.signal.aborted) return;
        reloadFn();
      },
    });

    if (abortRef.current === ctrl) {
      abortRef.current = null;
    }
    return outcome;
  };

  const openStream = (
    fromVersion: string,
    runId: number,
    options?: { passive?: boolean; reconnectAttempt?: number },
  ): UpdateStreamLike | null => {
    if (!mountedRef.current) return null;
    closeStream();

    let passive = options?.passive ?? false;
    let reconnectAttempt = options?.reconnectAttempt ?? 0;
    if (reconnectAttempt === 0) {
      lastProgressFingerprint = null;
    }
    if (runId > 0) {
      activeRunIdRef.current = runId;
    }

    const resolvedUrl = typeof streamUrl === "function" ? streamUrl() : streamUrl;
    const es = createEventSource(resolvedUrl);
    streamRef.current = es;

    es.onmessage = (ev) => {
      if (!mountedRef.current || streamRef.current !== es) return;
      let p: UpdateProgress;
      try {
        p = JSON.parse(ev.data) as UpdateProgress;
      } catch {
        return;
      }

      if (passive) {
        if (p.phase === "idle" || p.phase === "failed") {
          closeStream();
          return;
        }
        passive = false;
        if (typeof p.run_id === "number" && p.run_id > 0) {
          activeRunIdRef.current = p.run_id;
        }
        lastProgressFingerprint = progressFingerprint(p);
        setBusy(true);
        setProgress(p);
        if (p.phase === "staged") {
          closeStream();
          void waitForNewVersion(fromVersion);
        }
        return;
      }

      if (isStaleUpdateProgress(p, activeRunIdRef.current)) {
        // 重连后若服务端已重置为 idle（run_id === 0），说明进程已重启或状态已清空，避免按钮永久锁死。
        if (reconnectAttempt > 0 && p.phase === "idle" && (p.run_id ?? 0) === 0) {
          closeStream();
          setBusy(false);
          setProgress(null);
          onError("更新状态已重置，请点击「检查更新」确认当前版本");
        }
        return;
      }

      if (typeof p.run_id === "number" && p.run_id > activeRunIdRef.current) {
        activeRunIdRef.current = p.run_id;
      }
      const fingerprint = progressFingerprint(p);
      // 服务端每次订阅都会先补发当前进度快照；同一轮更新的重复快照不能清零重试计数，
      // 仅在观察到进度真实推进（状态变化）时才重置 reconnectAttempt。
      const hasNewProgress = lastProgressFingerprint !== null && fingerprint !== lastProgressFingerprint;
      lastProgressFingerprint = fingerprint;
      if (hasNewProgress) {
        reconnectAttempt = 0;
      }

      setProgress(p);
      if (p.phase === "failed") {
        closeStream();
        setBusy(false);
        onError(`更新失败：${p.error || p.message}`);
        return;
      }
      if (p.phase === "staged") {
        closeStream();
        void waitForNewVersion(fromVersion);
      }
    };

    es.onerror = () => {
      if (!mountedRef.current || streamRef.current !== es) return;
      closeStream();
      if (passive) return;

      const ctrl = beginAbortScope();
      void (async () => {
        const probe = await probeUpdateHealth(fromVersion, ctrl.signal, fetchFn);
        if (!mountedRef.current || ctrl.signal.aborted || probe.status === "aborted") return;

        if (probe.status === "new_version") {
          onSuccess(`已更新到 ${probe.version}，正在重新加载页面`);
          const waited = await sleepFn(reloadDelayMs, ctrl.signal);
          if (!waited || !mountedRef.current || ctrl.signal.aborted) return;
          reloadFn();
          return;
        }

        if (probe.status === "unreachable") {
          void waitForNewVersion(fromVersion);
          return;
        }

        if (reconnectAttempt < maxReconnects) {
          const slept = await sleepFn(reconnectDelayMs, ctrl.signal);
          if (!slept || !mountedRef.current || ctrl.signal.aborted) return;
          openStream(fromVersion, activeRunIdRef.current, { reconnectAttempt: reconnectAttempt + 1 });
          return;
        }

        if (abortRef.current === ctrl) {
          abortRef.current = null;
        }
        setBusy(false);
        onError("更新进度连接中断，请点击「检查更新」确认状态或重试");
      })();
    };

    return es;
  };

  const startUpdate = async (fromVersion: string) => {
    if (!mountedRef.current) return;
    closeStream();
    abortPendingWork();
    setBusy(true);
    setRestarting(false);
    setProgress({ phase: "downloading", percent: 0, message: "准备中…" });

    try {
      const res = await applyUpdate();
      if (!mountedRef.current) return;
      const runId = typeof res.run_id === "number" ? res.run_id : 0;
      activeRunIdRef.current = runId;
      openStream(fromVersion, runId);
    } catch (e) {
      if (!mountedRef.current) return;
      setBusy(false);
      setProgress(null);
      onError(`启动更新失败：${(e as Error).message}`);
    }
  };

  const startRollback = async (fromVersion: string) => {
    if (!mountedRef.current) return;
    closeStream();
    abortPendingWork();
    setBusy(true);

    try {
      await rollbackUpdate();
      if (!mountedRef.current) return;
      onSuccess("已切换到上一版本，正在重启…");
      void waitForNewVersion(fromVersion);
    } catch (e) {
      if (!mountedRef.current) return;
      setBusy(false);
      onError(`回滚失败：${(e as Error).message}`);
    }
  };

  const attachIfActive = (fromVersion: string) => {
    if (!mountedRef.current || streamRef.current || abortRef.current) return;
    openStream(fromVersion, 0, { passive: true });
  };

  return {
    closeStream,
    abortPendingWork,
    dispose,
    waitForNewVersion,
    openStream,
    startUpdate,
    startRollback,
    attachIfActive,
  };
}
