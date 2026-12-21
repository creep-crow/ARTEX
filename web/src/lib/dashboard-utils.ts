import type { FindingStats, Task } from "./types";

export const DASHBOARD_RECENT_FINDINGS_LIMIT = 8;

export interface DashboardFindingSummary {
  total: number;
  bySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

/**
 * Maps server-side whole-table FindingStats (including archived task aggregates)
 * into the dashboard stat card totals without truncating to a page size.
 */
export function mapDashboardFindingStats(stats: FindingStats | null | undefined): DashboardFindingSummary {
  return {
    total: stats?.total ?? 0,
    bySeverity: {
      critical: stats?.critical ?? 0,
      high: stats?.high ?? 0,
      medium: stats?.medium ?? 0,
      low: stats?.low ?? 0,
    },
  };
}

/**
 * Shallow comparator over the Task properties rendered or aggregated on the dashboard.
 * Avoids full-array JSON.stringify on every 5-second poll.
 */
export function tasksEqual(prev: readonly Task[], next: readonly Task[]): boolean {
  if (prev === next) return true;
  if (prev.length !== next.length) return false;
  for (let i = 0; i < prev.length; i++) {
    const a = prev[i];
    const b = next[i];
    if (a === b) continue;
    if (
      a.id !== b.id ||
      a.description !== b.description ||
      a.status !== b.status ||
      a.engine_mode !== b.engine_mode ||
      a.goals_total !== b.goals_total ||
      a.goals_met !== b.goals_met ||
      a.in_flight !== b.in_flight ||
      a.last_activity_unix !== b.last_activity_unix ||
      a.created_unix !== b.created_unix ||
      a.created_at !== b.created_at ||
      a.llm_profile_id !== b.llm_profile_id ||
      (a.tokens?.input_tokens ?? 0) !== (b.tokens?.input_tokens ?? 0) ||
      (a.tokens?.output_tokens ?? 0) !== (b.tokens?.output_tokens ?? 0) ||
      (a.tokens?.cache_read_tokens ?? 0) !== (b.tokens?.cache_read_tokens ?? 0) ||
      (a.tokens?.cache_write_tokens ?? 0) !== (b.tokens?.cache_write_tokens ?? 0)
    ) {
      return false;
    }
  }
  return true;
}
