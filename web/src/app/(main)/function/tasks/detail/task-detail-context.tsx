"use client";

import * as React from "react";

import type { InterceptApprovalRow, Stats, Task, TaskStatus } from "@/lib/types";

export const TERMINAL_TASK_STATUSES: ReadonlySet<TaskStatus> = new Set<TaskStatus>(["done", "failed", "timeout"]);

export function isTerminalTaskStatus(status?: TaskStatus | null): boolean {
  return status != null && TERMINAL_TASK_STATUSES.has(status);
}

export interface TaskDetailContextValue {
  taskId: string;
  task: Task | null;
  stats: Stats | null;
  interceptRows: InterceptApprovalRow[];
  pendingIntercepts: InterceptApprovalRow[];
  interceptPendingCount: number;
  interceptError: unknown;
  isTerminal: boolean;
  refreshTask: () => Promise<void>;
  refreshIntercepts: () => Promise<void>;
}

export const TaskDetailContext = React.createContext<TaskDetailContextValue | null>(null);

export function useTaskDetail(): TaskDetailContextValue {
  const ctx = React.useContext(TaskDetailContext);
  if (!ctx) {
    throw new Error("useTaskDetail must be used within a TaskDetailContext.Provider");
  }
  return ctx;
}
