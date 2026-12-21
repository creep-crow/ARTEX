"use client";

import * as React from "react";

import { AlertTriangleIcon, RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { cn } from "@/lib/utils";

export interface SectionErrorBoundaryProps {
  title?: string;
  description?: string;
  resetKeys?: readonly unknown[];
  className?: string;
  children: React.ReactNode;
}

interface SectionErrorBoundaryState {
  hasError: boolean;
}

function keysChanged(prev?: readonly unknown[], next?: readonly unknown[]): boolean {
  if (prev === next) return false;
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

export class SectionErrorBoundary extends React.Component<SectionErrorBoundaryProps, SectionErrorBoundaryState> {
  state: SectionErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): SectionErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error("[SectionErrorBoundary]", error, info.componentStack);
  }

  componentDidUpdate(prevProps: SectionErrorBoundaryProps): void {
    if (this.state.hasError && keysChanged(prevProps.resetKeys, this.props.resetKeys)) {
      this.setState({ hasError: false });
    }
  }

  private handleReset = () => {
    this.setState({ hasError: false });
  };

  render() {
    if (this.state.hasError) {
      return (
        <Empty className={cn("border py-10", this.props.className)}>
          <EmptyHeader>
            <EmptyMedia variant="icon" className="bg-destructive/10 text-destructive">
              <AlertTriangleIcon />
            </EmptyMedia>
            <EmptyTitle>{this.props.title ?? "此区域渲染失败"}</EmptyTitle>
            <EmptyDescription>
              {this.props.description ?? "组件在渲染数据时发生异常，但不影响页面其他功能。可点击下方按钮尝试恢复。"}
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button type="button" size="sm" variant="outline" onClick={this.handleReset}>
              <RefreshCwIcon data-icon="inline-start" />
              重新加载此区域
            </Button>
          </EmptyContent>
        </Empty>
      );
    }

    return this.props.children;
  }
}
