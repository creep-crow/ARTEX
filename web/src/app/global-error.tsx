"use client";

import * as React from "react";

import { AlertTriangleIcon, RefreshCwIcon, RotateCcwIcon } from "lucide-react";

import "./globals.css";

export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  React.useEffect(() => {
    console.error("[GlobalError]", error);
  }, [error]);

  return (
    <html lang="zh-CN">
      <body className="flex min-h-dvh items-center justify-center bg-background p-6 text-foreground antialiased">
        <div className="flex w-full max-w-md flex-col items-center gap-4 rounded-xl border bg-card p-8 text-center shadow-sm">
          <div className="flex size-10 items-center justify-center rounded-lg bg-destructive/10 text-destructive">
            <AlertTriangleIcon className="size-5" />
          </div>
          <div className="space-y-1.5">
            <h1 className="text-base font-semibold tracking-tight">页面遇到意外错误</h1>
            <p className="text-sm text-muted-foreground">
              界面渲染过程中出现异常。您可以先尝试重新加载当前视图，或刷新整个页面。
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={reset}
              className="inline-flex h-9 items-center justify-center gap-1.5 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
            >
              <RefreshCwIcon className="size-4" />
              重试
            </button>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex h-9 items-center justify-center gap-1.5 rounded-md border bg-background px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted"
            >
              <RotateCcwIcon className="size-4" />
              刷新页面
            </button>
          </div>
        </div>
      </body>
    </html>
  );
}
