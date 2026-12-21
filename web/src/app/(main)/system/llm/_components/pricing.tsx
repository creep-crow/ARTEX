"use client";

import * as React from "react";

import { DollarSignIcon, Loader2Icon, PlusIcon, SaveIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { LLMProfile, ModelPricing } from "@/lib/types";

interface PricingDraftRow {
  id: string;
  model: string;
  input: string;
  output: string;
  cacheRead: string;
  cacheWrite: string;
}

let nextRowId = 1;
function makeDraftRow(item?: Partial<ModelPricing>): PricingDraftRow {
  return {
    id: `row-${nextRowId++}`,
    model: item?.model ?? "",
    input: item?.input_per_million !== undefined ? String(item.input_per_million) : "",
    output: item?.output_per_million !== undefined ? String(item.output_per_million) : "",
    cacheRead: item?.cache_read_per_million !== undefined ? String(item.cache_read_per_million) : "",
    cacheWrite: item?.cache_write_per_million !== undefined ? String(item.cache_write_per_million) : "",
  };
}

function parseRate(raw: string, label: string, model: string): number {
  const trimmed = raw.trim();
  if (trimmed === "") return 0;
  const val = Number(trimmed);
  if (!Number.isFinite(val) || val < 0) {
    throw new Error(`模型「${model}」的${label}必须是非负数字`);
  }
  return val;
}

export function ModelPricingPanel({ profiles }: { profiles: LLMProfile[] }) {
  const [rows, setRows] = React.useState<PricingDraftRow[]>([]);
  const [usageModels, setUsageModels] = React.useState<string[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [pricing, usage] = await Promise.all([api.llmPricing(), api.usageStats(365).catch(() => null)]);
      setRows(pricing.map((p) => makeDraftRow(p)));
      const seen = new Set<string>();
      for (const m of usage?.by_model ?? []) {
        const name = m.model.trim();
        if (name && name !== "(unknown)") seen.add(name);
      }
      setUsageModels([...seen].sort());
    } catch (e) {
      toast.error(`加载模型定价失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const configuredKeys = React.useMemo(() => {
    const s = new Set<string>();
    for (const r of rows) {
      const k = r.model.trim().toLowerCase();
      if (k) s.add(k);
    }
    return s;
  }, [rows]);

  // Suggest unpriced models discovered from active profiles or live llm_usage ledger.
  const unpricedSuggestions = React.useMemo(() => {
    const candidates = new Set<string>();
    for (const p of profiles) {
      const m = p.model.trim();
      if (m) candidates.add(m);
    }
    for (const m of usageModels) candidates.add(m);
    return [...candidates].filter((m) => !configuredKeys.has(m.toLowerCase())).sort();
  }, [profiles, usageModels, configuredKeys]);

  const updateRow = (id: string, patch: Partial<PricingDraftRow>) => {
    setRows((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const addRow = (model = "") => {
    setRows((prev) => [...prev, makeDraftRow({ model })]);
  };

  const removeRow = (id: string) => {
    setRows((prev) => prev.filter((r) => r.id !== id));
  };

  const save = async () => {
    setSaving(true);
    try {
      const seen = new Set<string>();
      const payload: ModelPricing[] = [];
      for (const r of rows) {
        const model = r.model.trim();
        if (!model) {
          throw new Error("存在空的模型名称，请填写或删除该行");
        }
        const key = model.toLowerCase();
        if (seen.has(key)) {
          throw new Error(`模型「${model}」重复配置`);
        }
        seen.add(key);
        payload.push({
          model,
          input_per_million: parseRate(r.input, "输入单价", model),
          output_per_million: parseRate(r.output, "输出单价", model),
          cache_read_per_million: parseRate(r.cacheRead, "缓存读单价", model),
          cache_write_per_million: parseRate(r.cacheWrite, "缓存写单价", model),
        });
      }
      const saved = await api.saveLLMPricing(payload);
      setRows(saved.map((p) => makeDraftRow(p)));
      toast.success("已保存模型定价配置");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <DollarSignIcon className="size-4 text-muted-foreground" />
            模型单价表（USD / 1M Tokens）
          </CardTitle>
          <CardDescription className="mt-1">
            配置各模型的每百万 Token 单价（美元），用于在总览仪表盘计算<b>预估费用</b>与<b>单任务预估成本</b>
            。系统不内置硬编码厂商价格；未配置的模型将明确标记为 <code className="font-mono">Unpriced</code>
            ，不会显示为 $0.00。
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => addRow()} disabled={loading || saving}>
            <PlusIcon className="size-3.5" /> 添加模型
          </Button>
          <Button size="sm" onClick={() => void save()} disabled={loading || saving}>
            {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
            保存定价
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {unpricedSuggestions.length > 0 && (
          <div className="rounded-lg border bg-muted/20 p-3">
            <div className="mb-2 flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <span>当前未定价模型（点击快速加入）</span>
              <Badge variant="outline" className="border-amber-500/40 text-[10px] text-amber-700 dark:text-amber-400">
                Unpriced · {unpricedSuggestions.length}
              </Badge>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {unpricedSuggestions.map((model) => (
                <Button
                  key={model}
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 gap-1 font-mono text-xs"
                  onClick={() => addRow(model)}
                >
                  <PlusIcon className="size-3" />
                  {model}
                </Button>
              ))}
            </div>
          </div>
        )}

        {loading ? (
          <div className="flex items-center gap-2 py-8 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />
            加载模型定价…
          </div>
        ) : rows.length === 0 ? (
          <div className="rounded-lg border border-dashed p-8 text-center text-muted-foreground text-sm">
            尚未配置任何模型单价。点击上方未定价模型或「添加模型」开始配置。
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b bg-muted/30 text-left text-[11px] text-muted-foreground">
                  <th className="px-3 py-2 font-medium">模型名称 (model)</th>
                  <th className="px-3 py-2 font-medium">输入 ($/1M)</th>
                  <th className="px-3 py-2 font-medium">输出 ($/1M)</th>
                  <th className="px-3 py-2 font-medium">缓存读 ($/1M)</th>
                  <th className="px-3 py-2 font-medium">缓存写 ($/1M)</th>
                  <th className="w-12 px-3 py-2 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td className="px-3 py-2">
                      <Input
                        value={row.model}
                        onChange={(e) => updateRow(row.id, { model: e.target.value })}
                        placeholder="如 claude-sonnet-4"
                        className="h-8 min-w-44 font-mono text-xs"
                        aria-label="模型名称"
                      />
                    </td>
                    <td className="px-3 py-2">
                      <Input
                        type="number"
                        step="any"
                        min="0"
                        value={row.input}
                        onChange={(e) => updateRow(row.id, { input: e.target.value })}
                        placeholder="0.00"
                        className="h-8 w-28 font-mono text-xs tabular-nums"
                        aria-label={`${row.model || "模型"}输入单价`}
                      />
                    </td>
                    <td className="px-3 py-2">
                      <Input
                        type="number"
                        step="any"
                        min="0"
                        value={row.output}
                        onChange={(e) => updateRow(row.id, { output: e.target.value })}
                        placeholder="0.00"
                        className="h-8 w-28 font-mono text-xs tabular-nums"
                        aria-label={`${row.model || "模型"}输出单价`}
                      />
                    </td>
                    <td className="px-3 py-2">
                      <Input
                        type="number"
                        step="any"
                        min="0"
                        value={row.cacheRead}
                        onChange={(e) => updateRow(row.id, { cacheRead: e.target.value })}
                        placeholder="0.00"
                        className="h-8 w-28 font-mono text-xs tabular-nums"
                        aria-label={`${row.model || "模型"}缓存读单价`}
                      />
                    </td>
                    <td className="px-3 py-2">
                      <Input
                        type="number"
                        step="any"
                        min="0"
                        value={row.cacheWrite}
                        onChange={(e) => updateRow(row.id, { cacheWrite: e.target.value })}
                        placeholder="0.00"
                        className="h-8 w-28 font-mono text-xs tabular-nums"
                        aria-label={`${row.model || "模型"}缓存写单价`}
                      />
                    </td>
                    <td className="px-3 py-2 text-right">
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        aria-label={`删除 ${row.model || "该行"}`}
                        onClick={() => removeRow(row.id)}
                      >
                        <Trash2Icon className="size-3.5 text-destructive" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
