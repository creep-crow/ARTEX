"use client";

import { ApprovalRecords } from "@/components/approval-records";

import { useTaskDetail } from "../task-detail-context";

export function InterceptTab({ taskId }: { taskId: string }) {
  const { isTerminal, refreshIntercepts } = useTaskDetail();
  return (
    <ApprovalRecords
      key={taskId}
      taskId={taskId}
      pollingEnabled={!isTerminal}
      onMutated={() => void refreshIntercepts()}
    />
  );
}
