import type {
  ConvTokenSummary,
  ModelPricing,
  ProfileDayUsage,
  ProfileModelUsage,
  ProfileUsage,
  Task,
} from "./types.ts";

export const UNMAPPED_PROFILE_TAB = "__unmapped__" as const;

export type TokenTab = number | null | "all" | typeof UNMAPPED_PROFILE_TAB;
export type ProfileBucketKey = number | null | typeof UNMAPPED_PROFILE_TAB;

export interface TokenBucket {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  taskCount: number;
}

export interface UnmappedProfileDetail {
  rawName: string;
  displayLabel: string;
  calls: number;
  tasks: number;
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
}

export interface DailyTokenPoint {
  date: string;
  uncachedInput: number;
  cacheRead: number;
  cacheWrite: number;
  output: number;
}

export interface ModelCostRow {
  model: string;
  inputTokens: number;
  uncachedInputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  outputTokens: number;
  totalTokens: number;
  calls: number;
  priced: boolean;
  estimatedCostUsd: number | null;
}

export interface UsageCostSummary {
  status: "empty" | "priced" | "partial" | "unpriced";
  totalEstimatedCostUsd: number | null;
  costPerCompletedTaskUsd: number | null;
  completedTasks: number;
  pricedModelCount: number;
  unpricedModelCount: number;
  unpricedModels: string[];
  models: ModelCostRow[];
}

export function resolveLiveProfileKey(
  profileName: string,
  profileIdByName: Map<string, number>,
): number | typeof UNMAPPED_PROFILE_TAB {
  const matched = profileIdByName.get(profileName);
  return matched ?? UNMAPPED_PROFILE_TAB;
}

export function groupLiveProfileUsage(
  byProfile: ProfileUsage[],
  profileIdByName: Map<string, number>,
): {
  buckets: Map<ProfileBucketKey, TokenBucket>;
  unmappedDetails: UnmappedProfileDetail[];
} {
  const buckets = new Map<ProfileBucketKey, TokenBucket>();
  const unmappedDetails: UnmappedProfileDetail[] = [];

  for (const p of byProfile) {
    const key = resolveLiveProfileKey(p.profile_name, profileIdByName);
    const prev = buckets.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
    buckets.set(key, {
      input: prev.input + p.input_tokens,
      output: prev.output + p.output_tokens,
      cacheRead: prev.cacheRead + p.cache_read_tokens,
      cacheWrite: prev.cacheWrite + p.cache_write_tokens,
      taskCount: prev.taskCount + p.tasks,
    });
    if (key === UNMAPPED_PROFILE_TAB) {
      unmappedDetails.push({
        rawName: p.profile_name,
        displayLabel: p.profile_name.trim() ? p.profile_name : "(empty)",
        calls: p.calls,
        tasks: p.tasks,
        input: p.input_tokens,
        output: p.output_tokens,
        cacheRead: p.cache_read_tokens,
        cacheWrite: p.cache_write_tokens,
      });
    }
  }

  return { buckets, unmappedDetails };
}

export function toDailyTokenPoints(
  entries: Iterable<[string, { input: number; output: number; cacheRead: number; cacheWrite: number }]>,
): DailyTokenPoint[] {
  return [...entries]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, v]) => ({
      date: date.slice(5),
      uncachedInput: Math.max(0, v.input - v.cacheRead),
      cacheRead: v.cacheRead,
      cacheWrite: v.cacheWrite,
      output: v.output,
    }));
}

export function buildDailyTokenSeriesNew(
  daily: ProfileDayUsage[],
  profileIdByName: Map<string, number>,
  tokenTab: TokenTab,
  cutoff: string,
): DailyTokenPoint[] {
  const m = new Map<string, { input: number; output: number; cacheRead: number; cacheWrite: number }>();
  for (const d of daily) {
    if (d.date < cutoff) continue;
    const key = resolveLiveProfileKey(d.profile_name, profileIdByName);
    if (tokenTab !== "all" && key !== tokenTab) continue;
    const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
    m.set(d.date, {
      input: prev.input + d.input_tokens,
      output: prev.output + d.output_tokens,
      cacheRead: prev.cacheRead + d.cache_read_tokens,
      cacheWrite: prev.cacheWrite + (d.cache_write_tokens ?? 0),
    });
  }
  return toDailyTokenPoints(m.entries());
}

export function buildDailyTokenSeriesOld(
  tasks: Task[],
  convTokens: ConvTokenSummary[],
  defaultProfileId: number | null,
  tokenTab: TokenTab,
  cutoff: string,
): DailyTokenPoint[] {
  const m = new Map<string, { input: number; output: number; cacheRead: number; cacheWrite: number }>();
  const fold = (date: string, inp: number, out: number, cr: number, cw: number) => {
    if (date < cutoff) return;
    const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
    m.set(date, {
      input: prev.input + inp,
      output: prev.output + out,
      cacheRead: prev.cacheRead + cr,
      cacheWrite: prev.cacheWrite + cw,
    });
  };
  for (const t of tasks) {
    if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
    fold(
      t.created_at.slice(0, 10),
      t.tokens?.input_tokens ?? 0,
      t.tokens?.output_tokens ?? 0,
      t.tokens?.cache_read_tokens ?? 0,
      t.tokens?.cache_write_tokens ?? 0,
    );
  }
  for (const c of convTokens) {
    if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
    fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens, c.cache_write_tokens);
  }
  return toDailyTokenPoints(m.entries());
}

export function estimateUsageCost(
  byModel: ProfileModelUsage[],
  pricingList: ModelPricing[],
  profileIdByName: Map<string, number>,
  tokenTab: TokenTab,
  completedTasks: number,
): UsageCostSummary {
  const pricingByModel = new Map<string, ModelPricing>();
  for (const p of pricingList) {
    const key = p.model.trim().toLowerCase();
    if (key) pricingByModel.set(key, p);
  }

  const aggByModel = new Map<
    string,
    { input: number; output: number; cacheRead: number; cacheWrite: number; calls: number }
  >();
  for (const row of byModel) {
    const key = resolveLiveProfileKey(row.profile_name, profileIdByName);
    if (tokenTab !== "all" && key !== tokenTab) continue;
    const modelName = row.model.trim() || "(unknown)";
    const prev = aggByModel.get(modelName) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 };
    aggByModel.set(modelName, {
      input: prev.input + row.input_tokens,
      output: prev.output + row.output_tokens,
      cacheRead: prev.cacheRead + row.cache_read_tokens,
      cacheWrite: prev.cacheWrite + row.cache_write_tokens,
      calls: prev.calls + row.calls,
    });
  }

  if (aggByModel.size === 0) {
    return {
      status: "empty",
      totalEstimatedCostUsd: null,
      costPerCompletedTaskUsd: null,
      completedTasks,
      pricedModelCount: 0,
      unpricedModelCount: 0,
      unpricedModels: [],
      models: [],
    };
  }

  const models: ModelCostRow[] = [];
  const unpricedModels: string[] = [];
  let pricedSum = 0;
  let pricedModelCount = 0;

  for (const [model, v] of aggByModel.entries()) {
    const uncachedInput = Math.max(0, v.input - v.cacheRead);
    const rate = pricingByModel.get(model.toLowerCase());
    let estimatedCostUsd: number | null = null;
    if (rate) {
      estimatedCostUsd =
        (uncachedInput * rate.input_per_million +
          v.cacheRead * rate.cache_read_per_million +
          v.cacheWrite * rate.cache_write_per_million +
          v.output * rate.output_per_million) /
        1_000_000;
      pricedSum += estimatedCostUsd;
      pricedModelCount++;
    } else {
      unpricedModels.push(model);
    }
    models.push({
      model,
      inputTokens: v.input,
      uncachedInputTokens: uncachedInput,
      cacheReadTokens: v.cacheRead,
      cacheWriteTokens: v.cacheWrite,
      outputTokens: v.output,
      totalTokens: uncachedInput + v.cacheRead + v.cacheWrite + v.output,
      calls: v.calls,
      priced: rate !== undefined,
      estimatedCostUsd,
    });
  }

  models.sort((a, b) => b.totalTokens - a.totalTokens || a.model.localeCompare(b.model));

  const unpricedModelCount = unpricedModels.length;
  const status = pricedModelCount === 0 ? "unpriced" : unpricedModelCount > 0 ? "partial" : "priced";
  const totalEstimatedCostUsd = pricedModelCount > 0 ? pricedSum : null;
  const costPerCompletedTaskUsd =
    totalEstimatedCostUsd !== null && completedTasks > 0 ? totalEstimatedCostUsd / completedTasks : null;

  return {
    status,
    totalEstimatedCostUsd,
    costPerCompletedTaskUsd,
    completedTasks,
    pricedModelCount,
    unpricedModelCount,
    unpricedModels,
    models,
  };
}

export function formatUsd(amount: number): string {
  if (!Number.isFinite(amount)) return "—";
  if (amount === 0) return "$0.00";
  if (amount < 0.01) return `$${amount.toFixed(4)}`;
  if (amount < 100) return `$${amount.toFixed(2)}`;
  return `$${amount.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}
