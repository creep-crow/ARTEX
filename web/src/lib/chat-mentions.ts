export const mentionKinds = [
  { kind: "finding", label: "漏洞", alias: "finding" },
  { kind: "asset", label: "资产", alias: "asset" },
  { kind: "company", label: "企业", alias: "company" },
  { kind: "endpoint", label: "接口", alias: "api" },
  { kind: "ip", label: "IP", alias: "ip" },
  { kind: "app", label: "应用", alias: "app" },
  { kind: "root_domain", label: "域名", alias: "domain" },
  { kind: "subdomain", label: "子域名", alias: "subdomain" },
  { kind: "service", label: "服务", alias: "service" },
] as const;

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

export function activeMention(value: string, caret: number) {
  const before = value.slice(0, caret);
  const start = before.lastIndexOf("@");
  if (start < 0 || (start > 0 && /[\w.+/-]/.test(before[start - 1]))) return null;
  const query = before.slice(start + 1);
  if (/[[\]\r\n@]/.test(query) || query.length > 220) return null;
  return { start, end: caret, query };
}

export function mentionSearch(query: string) {
  const text = query.trimStart().toLowerCase();
  for (const item of mentionKinds) {
    for (const alias of [item.label.toLowerCase(), item.alias]) {
      if (text === alias || text.startsWith(`${alias} `) || (/[^a-z]/.test(alias) && text.startsWith(alias))) {
        return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
      }
    }
  }
  const categories = mentionKinds.filter(
    (item) => item.label.toLowerCase().startsWith(text) || item.alias.startsWith(text),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionToken(item: ChatMention) {
  const kind = mentionKinds.find((entry) => entry.kind === item.kind)?.label ?? "资产";
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "（" : "）"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  return `@[${kind}#${item.id} ${label}]`;
}

export function selectedMentions(value: string) {
  return [...value.matchAll(/@\[(漏洞|资产|企业|接口|IP|应用|域名|子域名|服务)#([0-9]+)(?: ([^\]\r\n]*))?\]/g)].map(
    (match) => ({
      token: match[0],
      label: `${match[1]} #${match[2]}${match[3] ? ` · ${match[3]}` : ""}`,
      start: match.index,
    }),
  );
}

export function formatMentionAnnouncement(params: {
  open: boolean;
  categories: readonly { kind: MentionKind; label: string }[];
  items: readonly ChatMention[];
  activeIndex: number;
  loading: boolean;
  error?: string;
  hasMore?: boolean;
}): string {
  const { open, categories, items, activeIndex, loading, error, hasMore } = params;
  if (!open) return "";
  if (categories.length > 0) {
    const index = Math.min(Math.max(activeIndex, 0), categories.length - 1);
    const active = categories[index];
    return `共 ${categories.length} 个引用类型，当前选中 ${active.label}，第 ${index + 1} 项`;
  }
  if (loading || error || items.length === 0) return "";
  const index = Math.min(Math.max(activeIndex, 0), items.length - 1);
  const active = items[index];
  const kindLabel = mentionKinds.find((kind) => kind.kind === active.kind)?.label;
  const optionLabel = kindLabel ? `${kindLabel} ${active.label} #${active.id}` : `${active.label} #${active.id}`;
  return `共 ${items.length} 条匹配记录${hasMore ? "，可继续加载更多" : ""}，当前选中 ${optionLabel}，第 ${index + 1} 项`;
}
