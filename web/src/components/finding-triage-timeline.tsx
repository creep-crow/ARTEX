"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, PencilIcon, SendIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { assigneeInitials, formatShortMonthDay, roleDisplayLabel } from "@/lib/finding-sla";
import { formatTimestamp } from "@/lib/format";
import type { FindingNote } from "@/lib/types";
import { cn } from "@/lib/utils";

interface FindingTriageTimelineProps {
  findingId: string;
  readOnly?: boolean;
  refreshTrigger?: number;
}

function renderEventDescription(note: FindingNote) {
  const meta = note.metadata ?? {};
  const kind = note.event_kind ?? "";

  if (kind === "status_changed") {
    const from = typeof meta.from === "string" ? meta.from : "";
    const to = typeof meta.to === "string" ? meta.to : "";
    return (
      <>
        <span className="text-muted-foreground">将状态从</span>{" "}
        {from ? <StatusBadge domain="finding" value={from} className="mx-0.5 align-middle" /> : null}
        <span className="mx-1 text-muted-foreground">→</span>
        {to ? <StatusBadge domain="finding" value={to} className="mx-0.5 align-middle" /> : null}
      </>
    );
  }

  if (kind === "severity_changed") {
    const from = typeof meta.from === "string" ? meta.from : "";
    const to = typeof meta.to === "string" ? meta.to : "";
    return (
      <>
        <span className="text-muted-foreground">将严重等级从</span>{" "}
        {from ? <StatusBadge domain="severity" value={from} className="mx-0.5 align-middle" /> : null}
        <span className="mx-1 text-muted-foreground">→</span>
        {to ? <StatusBadge domain="severity" value={to} className="mx-0.5 align-middle" /> : null}
      </>
    );
  }

  if (kind === "assignee_changed") {
    const toName = typeof meta.to_name === "string" ? meta.to_name : "";
    const fromName = typeof meta.from_name === "string" ? meta.from_name : "";
    if (!toName) {
      return (
        <span className="text-muted-foreground">取消了负责人指派{fromName ? `（原负责人：${fromName}）` : ""}</span>
      );
    }
    return (
      <>
        <span className="text-muted-foreground">将负责人指派为</span>{" "}
        <span className="font-medium text-foreground">{toName}</span>
      </>
    );
  }

  if (kind === "sla_changed") {
    const to = typeof meta.to === "string" ? meta.to : "";
    return to ? (
      <>
        <span className="text-muted-foreground">将 SLA 截止时间调整为</span>{" "}
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{formatShortMonthDay(to) || to}</code>
      </>
    ) : (
      <span className="text-muted-foreground">清除了 SLA 截止时间</span>
    );
  }

  if (kind === "risk_acceptance_changed") {
    const to = typeof meta.to === "string" ? meta.to : "";
    return to ? (
      <>
        <span className="text-muted-foreground">设置风险接受截止日期为</span>{" "}
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{formatShortMonthDay(to) || to}</code>
      </>
    ) : (
      <span className="text-muted-foreground">清除了风险接受截止日期</span>
    );
  }

  if (kind === "duplicate_changed") {
    const to = typeof meta.to === "number" ? meta.to : Number(meta.to ?? 0);
    const toTitle = typeof meta.to_title === "string" ? meta.to_title : "";
    if (to > 0) {
      return (
        <>
          <span className="text-muted-foreground">关联规范漏洞</span>{" "}
          <Link
            href={`/function/findings/detail?id=${to}`}
            className="font-mono text-xs font-medium text-primary hover:underline"
          >
            #{to}
            {toTitle ? ` ${toTitle}` : ""}
          </Link>
        </>
      );
    }
    return <span className="text-muted-foreground">取消了重复漏洞关联</span>;
  }

  return <span className="text-muted-foreground">{note.body || "更新了漏洞研判信息"}</span>;
}

export function FindingTriageTimeline({ findingId, readOnly = false, refreshTrigger = 0 }: FindingTriageTimelineProps) {
  const [notes, setNotes] = React.useState<FindingNote[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [draft, setDraft] = React.useState("");
  const [posting, setPosting] = React.useState(false);
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [editBody, setEditBody] = React.useState("");
  const [savingEdit, setSavingEdit] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!findingId) return;
    try {
      const items = await api.findingNotes(findingId);
      setNotes(items);
    } catch (e) {
      toast.error(`加载研判记录失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    void refreshTrigger;
    void load();
  }, [load, refreshTrigger]);

  const handlePost = async () => {
    const body = draft.trim();
    if (!body || posting || readOnly) return;
    setPosting(true);
    try {
      const created = await api.createFindingNote(findingId, body);
      setNotes((prev) => [...prev, created]);
      setDraft("");
      toast.success("研判备注已发布");
    } catch (e) {
      toast.error(`发布失败：${(e as Error).message}`);
    } finally {
      setPosting(false);
    }
  };

  const startEdit = (note: FindingNote) => {
    setEditingId(note.id);
    setEditBody(note.body);
  };

  const cancelEdit = () => {
    setEditingId(null);
    setEditBody("");
  };

  const handleSaveEdit = async (noteId: number) => {
    const body = editBody.trim();
    if (!body || savingEdit || readOnly) return;
    setSavingEdit(true);
    try {
      const updated = await api.editFindingNote(findingId, noteId, body);
      setNotes((prev) => prev.map((item) => (item.id === noteId ? updated : item)));
      cancelEdit();
      toast.success("研判备注已更新");
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSavingEdit(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2">
        <CardTitle className="text-sm">研判备注与活动</CardTitle>
        <span className="text-xs text-muted-foreground tabular-nums">{notes.length} 条记录</span>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        {loading ? (
          <div className="flex items-center justify-center py-6">
            <Spinner />
          </div>
        ) : notes.length === 0 ? (
          <p className="text-sm text-muted-foreground">暂无研判备注或状态变更记录。</p>
        ) : (
          <div className="relative space-y-4 pl-6 before:absolute before:top-2 before:bottom-2 before:left-[9px] before:w-px before:bg-border">
            {notes.map((entry) => {
              const roleLabel = roleDisplayLabel(entry.author_role);
              if (entry.entry_type === "event") {
                const isStatusEvent = entry.event_kind === "status_changed" || entry.event_kind === "severity_changed";
                return (
                  <div key={entry.id} className="relative flex items-start gap-2.5">
                    <span className="absolute top-1 -left-6 flex size-[19px] items-center justify-center rounded-full border bg-background">
                      <span
                        className={cn("size-2 rounded-full", isStatusEvent ? "bg-primary" : "bg-muted-foreground/70")}
                      />
                    </span>
                    <div className="min-w-0 flex-1 pt-0.5 text-xs leading-relaxed">
                      <span className="font-semibold text-foreground">{entry.author_name || "ARTEX"}</span>{" "}
                      <span className="text-muted-foreground">({roleLabel})</span> {renderEventDescription(entry)}{" "}
                      <span className="text-muted-foreground tabular-nums">
                        · {formatTimestamp(entry.created_at, { style: "zh-short" })}
                      </span>
                    </div>
                  </div>
                );
              }

              const isEditing = editingId === entry.id;
              const initials = assigneeInitials(entry.author_name).slice(0, 1);
              return (
                <div key={entry.id} className="relative">
                  <span className="absolute top-3 -left-6 flex size-[19px] items-center justify-center rounded-full border border-primary/30 bg-primary/10 text-[10px] font-semibold text-primary">
                    {initials}
                  </span>
                  <div className="rounded-lg border bg-muted/25 p-3.5">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-foreground">{entry.author_name || "ARTEX"}</span>
                        <Badge variant="secondary" className="h-5 px-1.5 text-[11px] font-medium">
                          {roleLabel}
                        </Badge>
                        {entry.edited_at ? (
                          <span
                            className="text-[11px] text-muted-foreground"
                            title={
                              entry.edited_by_name
                                ? `由 ${entry.edited_by_name} 编辑于 ${formatTimestamp(entry.edited_at, { style: "zh-full" })}`
                                : undefined
                            }
                          >
                            已编辑
                          </span>
                        ) : null}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs text-muted-foreground tabular-nums">
                          {formatTimestamp(entry.created_at, { style: "zh-short" })}
                        </span>
                        {!readOnly && !isEditing ? (
                          <Button
                            type="button"
                            size="icon-xs"
                            variant="ghost"
                            aria-label="编辑备注"
                            onClick={() => startEdit(entry)}
                            className="text-muted-foreground hover:text-foreground"
                          >
                            <PencilIcon className="size-3.5" />
                          </Button>
                        ) : null}
                      </div>
                    </div>

                    {isEditing ? (
                      <div className="flex flex-col gap-2">
                        <Textarea
                          value={editBody}
                          onChange={(e) => setEditBody(e.target.value)}
                          rows={3}
                          aria-label="编辑研判备注"
                          className="bg-background text-sm"
                        />
                        <div className="flex items-center justify-end gap-2">
                          <Button type="button" size="xs" variant="ghost" onClick={cancelEdit} disabled={savingEdit}>
                            <XIcon data-icon="inline-start" /> 取消
                          </Button>
                          <Button
                            type="button"
                            size="xs"
                            onClick={() => void handleSaveEdit(entry.id)}
                            disabled={savingEdit || !editBody.trim()}
                          >
                            <CheckIcon data-icon="inline-start" /> {savingEdit ? "保存中…" : "保存"}
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <p className="text-sm leading-relaxed whitespace-pre-wrap text-foreground">{entry.body}</p>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {!readOnly ? (
          <div className="flex flex-col gap-2.5 border-t pt-4">
            <Textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="添加研判备注或处置依据…"
              aria-label="添加研判备注或处置依据"
              rows={3}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  void handlePost();
                }
              }}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">支持记录复现依据、WAF 临时规则或修复协同信息</span>
              <Button type="button" size="sm" onClick={() => void handlePost()} disabled={posting || !draft.trim()}>
                <SendIcon data-icon="inline-start" />
                {posting ? "发布中…" : "发布备注"}
              </Button>
            </div>
          </div>
        ) : (
          <p className="border-t pt-3 text-xs text-muted-foreground">
            当前视图为只读模式，仅运维与管理员可添加或编辑研判备注。
          </p>
        )}
      </CardContent>
    </Card>
  );
}
