"use client";

import * as React from "react";

import Link from "next/link";

import { AlertTriangleIcon, HomeIcon, RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";

export default function MainError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  React.useEffect(() => {
    console.error("[MainError]", error);
  }, [error]);

  return (
    <div className="flex flex-1 items-center justify-center p-6">
      <Empty className="max-w-lg border py-12">
        <EmptyHeader>
          <EmptyMedia variant="icon" className="bg-destructive/10 text-destructive">
            <AlertTriangleIcon />
          </EmptyMedia>
          <EmptyTitle>当前页面渲染失败</EmptyTitle>
          <EmptyDescription>
            页面在展示数据时遇到意外错误，左侧导航仍可正常切换。您可以点击重试或返回总览页。
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <div className="flex flex-wrap items-center justify-center gap-2">
            <Button type="button" size="sm" onClick={reset}>
              <RefreshCwIcon data-icon="inline-start" />
              重试
            </Button>
            <Button asChild type="button" size="sm" variant="outline">
              <Link href="/dashboard">
                <HomeIcon data-icon="inline-start" />
                返回总览
              </Link>
            </Button>
          </div>
        </EmptyContent>
      </Empty>
    </div>
  );
}
