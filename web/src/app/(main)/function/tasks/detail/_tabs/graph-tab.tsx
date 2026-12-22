"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { useVisibilityPoll, type VisibilityPollContext } from "@/hooks/use-visibility-poll";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";

import { useTaskDetail } from "../task-detail-context";

export function GraphTab({ taskId }: { taskId: string }) {
  const { isTerminal } = useTaskDetail();
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // 上一次图数据的签名:轮询拿到相同数据时跳过 setState,避免整图无谓重建(拖动时
  // 才不会被 20s 轮询打断而顿挫)。只取影响渲染的字段。
  const sigRef = React.useRef("");

  React.useEffect(() => {
    void taskId;
    sigRef.current = ""; // 换任务:强制下一次刷新
  }, [taskId]);

  const loadGraph = React.useCallback(
    async (ctx: VisibilityPollContext) => {
      try {
        const g = await api.explorationGraph(taskId);
        if (!ctx.isCurrent()) return;
        const ns = g.nodes ?? [];
        const es = g.edges ?? [];
        const sig = JSON.stringify([
          ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
          es.map((e) => [e.src, e.dst, e.rel]),
        ]);
        if (sig === sigRef.current) return; // 无变化 → 不重建
        sigRef.current = sig;
        setNodes(ns);
        setEdges(es);
      } catch {
        /* keep last good data */
      }
    },
    [taskId],
  );

  useVisibilityPoll(loadGraph, {
    intervalMs: 20_000,
    enabled: !isTerminal,
    immediate: true,
    refreshOnDisable: true,
    resetKey: taskId,
  });

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
