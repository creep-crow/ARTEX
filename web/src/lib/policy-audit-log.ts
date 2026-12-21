export interface LocalDateRangeBounds {
  from?: string;
  to_before?: string;
}

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function parseDateOnly(raw: string): { year: number; month: number; day: number } | null {
  const m = DATE_ONLY_RE.exec(raw.trim());
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (!Number.isInteger(year) || month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }
  const probe = new Date(Date.UTC(year, month - 1, day));
  if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) {
    return null;
  }
  return { year, month, day };
}

function dayStartIso(year: number, month: number, dayOffset: number, tzOffsetMinutes?: number): string {
  if (typeof tzOffsetMinutes === "number" && Number.isFinite(tzOffsetMinutes)) {
    return new Date(Date.UTC(year, month - 1, dayOffset, 0, 0, 0, 0) + tzOffsetMinutes * 60_000).toISOString();
  }
  return new Date(year, month - 1, dayOffset, 0, 0, 0, 0).toISOString();
}

/**
 * Converts local calendar YYYY-MM-DD bounds into a UTC half-open [from, to_before)
 * interval aligned with the user's local timezone (start of `fromDate` 00:00:00
 * inclusive through start of the day after `toDate` 00:00:00 exclusive).
 *
 * `tzOffsetMinutes` follows Date.prototype.getTimezoneOffset() (UTC - local, e.g. -480 for Asia/Shanghai).
 */
export function localDateRangeToUtcBounds(
  fromDate: string,
  toDate: string,
  tzOffsetMinutes?: number,
): LocalDateRangeBounds {
  const out: LocalDateRangeBounds = {};
  const fromParts = parseDateOnly(fromDate);
  if (fromParts) {
    out.from = dayStartIso(fromParts.year, fromParts.month, fromParts.day, tzOffsetMinutes);
  }
  const toParts = parseDateOnly(toDate);
  if (toParts) {
    out.to_before = dayStartIso(toParts.year, toParts.month, toParts.day + 1, tzOffsetMinutes);
  }
  return out;
}

export interface LatestRequestCallbacks<T> {
  onStart?: () => void;
  onSuccess: (result: T) => void;
  onError?: (err: unknown) => void;
  onFinish?: () => void;
}

export interface LatestRequestRunner {
  run: <T>(fetcher: () => Promise<T>, callbacks: LatestRequestCallbacks<T>) => Promise<void>;
  dispose: () => void;
}

/**
 * Coordinates async requests so that out-of-order responses or errors from
 * superseded requests never overwrite state, totals, or loading flags belonging
 * to the latest active request.
 */
export function createLatestRequestRunner(): LatestRequestRunner {
  let latestSeq = 0;
  let disposed = false;

  return {
    async run<T>(fetcher: () => Promise<T>, callbacks: LatestRequestCallbacks<T>): Promise<void> {
      const seq = ++latestSeq;
      if (disposed) return;
      callbacks.onStart?.();
      try {
        const result = await fetcher();
        if (disposed || seq !== latestSeq) return;
        callbacks.onSuccess(result);
      } catch (err) {
        if (disposed || seq !== latestSeq) return;
        callbacks.onError?.(err);
      } finally {
        if (!disposed && seq === latestSeq) {
          callbacks.onFinish?.();
        }
      }
    },
    dispose() {
      disposed = true;
      latestSeq += 1;
    },
  };
}

/**
 * Splits task intercept rules into currently active rules and read-only historical
 * revoked rules so counts and rendering stay consistent before and after refresh.
 */
export function partitionTaskInterceptRules<T extends { status?: string }>(
  rules: readonly T[],
): { active: T[]; revoked: T[] } {
  const active: T[] = [];
  const revoked: T[] = [];
  for (const r of rules) {
    if (r.status === "revoked") {
      revoked.push(r);
    } else {
      active.push(r);
    }
  }
  return { active, revoked };
}
