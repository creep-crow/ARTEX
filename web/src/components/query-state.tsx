"use client";

import type * as React from "react";

import { AlertCircleIcon, RefreshCwIcon, WifiOffIcon } from "lucide-react";

import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { formatApiError, isNetworkApiError } from "@/lib/api-error";
import { cn } from "@/lib/utils";

export interface QueryErrorStateProps {
  title?: string;
  description?: string;
  error?: unknown;
  onRetry?: () => void;
  retryLabel?: string;
  retrying?: boolean;
  secondaryAction?: React.ReactNode;
  className?: string;
}

export function QueryErrorState({
  title = "数据加载失败",
  description,
  error,
  onRetry,
  retryLabel = "重试",
  retrying = false,
  secondaryAction,
  className,
}: QueryErrorStateProps) {
  const networkError = isNetworkApiError(error);
  const resolvedDescription = description ?? formatApiError(error, "暂时无法获取数据，请稍后重试");

  return (
    <Empty className={cn("border py-14", className)}>
      <EmptyHeader>
        <EmptyMedia variant="icon" className="bg-destructive/10 text-destructive">
          {networkError ? <WifiOffIcon /> : <AlertCircleIcon />}
        </EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        <EmptyDescription>{resolvedDescription}</EmptyDescription>
      </EmptyHeader>
      {(onRetry ?? secondaryAction) && (
        <EmptyContent>
          <div className="flex flex-wrap items-center justify-center gap-2">
            {onRetry && (
              <Button type="button" size="sm" onClick={onRetry} disabled={retrying}>
                <RefreshCwIcon className={cn(retrying && "animate-spin")} data-icon="inline-start" />
                {retrying ? "重试中…" : retryLabel}
              </Button>
            )}
            {secondaryAction}
          </div>
        </EmptyContent>
      )}
    </Empty>
  );
}

export interface StaleDataBannerProps {
  title?: string;
  description?: string;
  error?: unknown;
  onRetry?: () => void;
  retryLabel?: string;
  retrying?: boolean;
  className?: string;
}

export function StaleDataBanner({
  title = "数据刷新失败",
  description,
  error,
  onRetry,
  retryLabel = "重试",
  retrying = false,
  className,
}: StaleDataBannerProps) {
  const resolvedDescription = description ?? formatApiError(error, "当前显示的是上次获取的数据，请稍后重试");

  return (
    <Alert
      variant="destructive"
      className={cn("border-destructive/30 bg-destructive/5", onRetry && "pr-24", className)}
    >
      <AlertCircleIcon />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{resolvedDescription}</AlertDescription>
      {onRetry && (
        <AlertAction>
          <Button type="button" size="sm" variant="outline" onClick={onRetry} disabled={retrying}>
            <RefreshCwIcon className={cn(retrying && "animate-spin")} data-icon="inline-start" />
            {retrying ? "刷新中…" : retryLabel}
          </Button>
        </AlertAction>
      )}
    </Alert>
  );
}

export function TableSkeleton({ rows = 6, className }: { rows?: number; className?: string }) {
  const rowKeys = Array.from({ length: rows }, (_, idx) => `row-${idx}`);
  return (
    <div
      role="status"
      aria-label="正在加载数据"
      className={cn("mx-4 flex flex-col gap-3 rounded-lg border p-4 lg:mx-6", className)}
    >
      <div className="flex items-center gap-4 border-b pb-3">
        <Skeleton className="h-4 w-12" />
        <Skeleton className="h-4 w-40" />
        <Skeleton className="h-4 w-32" />
        <Skeleton className="ml-auto h-4 w-20" />
        <Skeleton className="h-4 w-16" />
      </div>
      {rowKeys.map((key) => (
        <div key={key} className="flex items-center gap-4 py-1.5">
          <Skeleton className="h-4 w-12" />
          <Skeleton className="h-4 w-48 max-w-[35%]" />
          <Skeleton className="h-4 flex-1" />
          <Skeleton className="h-5 w-16 rounded-full" />
          <Skeleton className="h-4 w-16" />
        </div>
      ))}
    </div>
  );
}

export function DetailSkeleton({ className }: { className?: string }) {
  return (
    <div role="status" aria-label="正在加载详情" className={cn("flex flex-1 flex-col gap-4 p-4 lg:p-6", className)}>
      <div className="flex items-center gap-3 border-b pb-4">
        <Skeleton className="size-7 rounded-md" />
        <Skeleton className="h-5 w-56" />
        <Skeleton className="h-5 w-16 rounded-full" />
        <Skeleton className="ml-auto h-8 w-24 rounded-md" />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="flex flex-col gap-4 lg:col-span-2">
          <div className="rounded-xl border p-4">
            <Skeleton className="mb-3 h-4 w-24" />
            <Skeleton className="mb-2 h-4 w-full" />
            <Skeleton className="mb-2 h-4 w-5/6" />
            <Skeleton className="h-4 w-2/3" />
          </div>
          <div className="rounded-xl border p-4">
            <Skeleton className="mb-3 h-4 w-28" />
            <Skeleton className="h-32 w-full rounded-md" />
          </div>
        </div>
        <div className="rounded-xl border p-4">
          <Skeleton className="mb-4 h-4 w-20" />
          <div className="space-y-3">
            <Skeleton className="h-6 w-full" />
            <Skeleton className="h-6 w-full" />
            <Skeleton className="h-6 w-full" />
            <Skeleton className="h-6 w-full" />
          </div>
        </div>
      </div>
    </div>
  );
}
