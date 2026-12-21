export function normalizePathname(raw: string): string {
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  const trimmed = decoded.replace(/\/+$/, "");
  return trimmed || "/";
}

export function isNestedPathMatch(pathname: string, url: string): boolean {
  const normalizedPath = normalizePathname(pathname);
  const normalizedUrl = normalizePathname(url);
  if (normalizedPath === normalizedUrl) return true;
  return normalizedUrl !== "/" && normalizedPath.startsWith(`${normalizedUrl}/`);
}

export function getActiveSubItemUrl(pathname: string, subUrls: readonly string[]): string | null {
  let bestMatch: string | null = null;
  let bestLength = -1;

  for (const url of subUrls) {
    if (!isNestedPathMatch(pathname, url)) continue;
    const normalizedLength = normalizePathname(url).length;
    if (normalizedLength > bestLength) {
      bestLength = normalizedLength;
      bestMatch = url;
    }
  }

  return bestMatch;
}

export function resolveTabParam<T extends string>(raw: string | null, allowed: readonly T[], fallback: T): T {
  if (raw && (allowed as readonly string[]).includes(raw)) {
    return raw as T;
  }
  return fallback;
}

export function buildTabUrl(pathname: string, searchParams: { toString(): string }, nextTab: string): string {
  const params = new URLSearchParams(searchParams.toString());
  params.set("tab", nextTab);
  const qs = params.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

export function resolveVisibleTabs<P extends { readonly value: string }, O extends { readonly value: string }>(
  primaryTabs: readonly P[],
  overflowTabs: readonly O[],
  activeValue: string,
): { visibleTabs: readonly (P | O)[]; activeOverflowTab: O | null } {
  const activeOverflowTab = overflowTabs.find((tab) => tab.value === activeValue) ?? null;
  if (!activeOverflowTab) {
    return { visibleTabs: primaryTabs, activeOverflowTab: null };
  }
  return {
    visibleTabs: [...primaryTabs, activeOverflowTab],
    activeOverflowTab,
  };
}
