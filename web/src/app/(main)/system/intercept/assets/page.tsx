"use client";

import * as React from "react";

import { ArchiveXIcon, BanIcon, HistoryIcon, PencilIcon, PlusIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { PolicyAuditLogPanel } from "@/components/governance/policy-audit-log";
import { ChangeReasonDialog } from "@/components/governance/reason-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AssetInterceptKind, AssetInterceptRule } from "@/lib/types";

// ---- kind 元信息 ----

const KIND_OPTIONS: { value: AssetInterceptKind; label: string; group: string; placeholder: string }[] = [
  { value: "exact_domain", label: "域名（全等）", group: "全等匹配", placeholder: "example.gov.cn" },
  { value: "exact_ip", label: "IP（全等）", group: "全等匹配", placeholder: "203.0.113.10" },
  { value: "exact_url", label: "URL（全等）", group: "全等匹配", placeholder: "https://example.gov.cn/login" },
  { value: "fuzzy_domain", label: "域名（模糊）", group: "模糊匹配", placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: "IP（模糊）", group: "模糊匹配", placeholder: "203.0.113." },
  { value: "fuzzy_url", label: "URL（模糊）", group: "模糊匹配", placeholder: "/admin" },
  { value: "cidr", label: "CIDR 网段", group: "网段", placeholder: "192.168.0.0/16" },
];

const KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

const KIND_GROUPS = ["全等匹配", "模糊匹配", "网段"];

function KindBadge({ kind }: { kind: AssetInterceptKind }) {
  const fuzzy = kind.startsWith("fuzzy_");
  const cidr = kind === "cidr";
  return (
    <Badge
      variant="outline"
      className={
        cidr
          ? "border-sky-400 text-sky-600"
          : fuzzy
            ? "border-amber-400 text-amber-600"
            : "border-emerald-400 text-emerald-600"
      }
    >
      {KIND_LABEL[kind]}
    </Badge>
  );
}

function Field({
  label,
  hint,
  required,
  children,
}: {
  label: string;
  hint?: string;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wide">
        {label}
        {required && <span className="ml-1 text-destructive">*</span>}
      </Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

// ---- form state ----

type RuleForm = {
  enabled: boolean;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  reason: string;
};

const defaultForm = (): RuleForm => ({ enabled: true, kind: "fuzzy_domain", pattern: "", note: "", reason: "" });

function frontValidate(form: RuleForm): string | null {
  const p = form.pattern.trim();
  if (!p) return "匹配内容不能为空";
  if (form.kind === "cidr" && !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(p)) {
    return "CIDR 格式无效，形如 192.168.0.0/16";
  }
  if (!form.reason.trim()) return "请填写本次策略变更的原因";
  return null;
}

type PendingAction =
  | { type: "revoke"; rule: AssetInterceptRule }
  | { type: "toggle"; rule: AssetInterceptRule; nextEnabled: boolean };

// ---- page ----

export default function AssetInterceptPage() {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AssetInterceptRule | null>(null);
  const [form, setForm] = React.useState<RuleForm>(defaultForm());
  const [saving, setSaving] = React.useState(false);
  const [pendingAction, setPendingAction] = React.useState<PendingAction | null>(null);
  const [actionSubmitting, setActionSubmitting] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setRules(await api.assetInterceptRules());
    } catch {
      toast.error("加载资产拦截规则失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  function set(patch: Partial<RuleForm>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function openNew() {
    setEditing(null);
    setForm(defaultForm());
    setOpen(true);
  }

  function openEdit(rule: AssetInterceptRule) {
    if (rule.status === "revoked") return;
    setEditing(rule);
    setForm({ enabled: rule.enabled, kind: rule.kind, pattern: rule.pattern, note: rule.note, reason: "" });
    setOpen(true);
  }

  async function handleSave() {
    const err = frontValidate(form);
    if (err) {
      toast.error(err);
      return;
    }
    const payload = {
      enabled: form.enabled,
      kind: form.kind,
      pattern: form.pattern.trim(),
      note: form.note,
      reason: form.reason.trim(),
    };
    setSaving(true);
    try {
      if (editing) {
        await api.updateAssetInterceptRule(editing.id, payload);
        toast.success("规则已更新并写入审计日志");
      } else {
        await api.createAssetInterceptRule(payload);
        toast.success("规则已创建并写入审计日志");
      }
      setOpen(false);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function handleConfirmPendingAction(reason: string) {
    if (!pendingAction) return;
    setActionSubmitting(true);
    try {
      if (pendingAction.type === "revoke") {
        await api.revokeAssetInterceptRule(pendingAction.rule.id, reason);
        toast.success("规则已软删除撤销并写入审计日志");
      } else {
        await api.toggleAssetInterceptRule(pendingAction.rule.id, pendingAction.nextEnabled, reason);
        toast.success(pendingAction.nextEnabled ? "规则已启用并记录审计" : "规则已停用并记录审计");
      }
      setPendingAction(null);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setActionSubmitting(false);
    }
  }

  const placeholder = KIND_OPTIONS.find((o) => o.value === form.kind)?.placeholder ?? "";

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      {/* header */}
      <div className="flex items-center gap-2.5">
        <BanIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">资产拦截</h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            全局资产黑名单：命中的域名 / IP / URL / 网段将被拦截；所有规则变更与撤销均受不可变策略审计保护
          </p>
        </div>
      </div>

      <Tabs defaultValue="rules" className="flex-1">
        <TabsList>
          <TabsTrigger value="rules">资产拦截规则</TabsTrigger>
          <TabsTrigger value="audit" className="gap-1.5">
            <HistoryIcon className="h-3.5 w-3.5" />
            策略审计日志
          </TabsTrigger>
        </TabsList>

        <TabsContent value="rules" className="mt-4 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-muted-foreground">
              支持全等与模糊匹配的域名 / IP / URL，以及 CIDR 网段；默认内置保护政府（.gov / .gov.cn）与教育（.edu /
              .edu.cn）域名，内置规则不可物理删除，停用或撤销须提供显式原因
            </p>
            <Button onClick={openNew} size="sm" className="shrink-0">
              <PlusIcon className="h-4 w-4" />
              新建规则
            </Button>
          </div>

          <Card>
            <CardContent className="p-0">
              {loading ? (
                <p className="p-6 text-sm text-muted-foreground">加载中…</p>
              ) : rules.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
                  <BanIcon className="h-8 w-8 text-muted-foreground/40" />
                  <p className="text-sm text-muted-foreground">暂无资产拦截规则</p>
                  <Button size="sm" variant="outline" onClick={openNew}>
                    <PlusIcon className="h-4 w-4" />
                    新建第一条规则
                  </Button>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-[130px]">类型</TableHead>
                      <TableHead>匹配内容</TableHead>
                      <TableHead>备注 / 状态</TableHead>
                      <TableHead className="w-[84px] text-center">生命周期</TableHead>
                      <TableHead className="w-[64px] text-center">启用</TableHead>
                      <TableHead className="w-[88px]" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => {
                      const isRevoked = rule.status === "revoked";
                      return (
                        <TableRow
                          key={rule.id}
                          className={isRevoked ? "opacity-55 bg-muted/20" : !rule.enabled ? "opacity-55" : ""}
                        >
                          <TableCell>
                            <KindBadge kind={rule.kind} />
                          </TableCell>
                          <TableCell className="max-w-[260px]">
                            <code
                              className={`block truncate rounded bg-muted px-1.5 py-0.5 text-xs font-mono ${isRevoked ? "line-through text-muted-foreground" : ""}`}
                            >
                              {rule.pattern}
                            </code>
                          </TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            <div className="flex flex-col gap-0.5">
                              <div className="flex items-center gap-1.5">
                                {rule.builtin && (
                                  <Badge
                                    variant="secondary"
                                    className="shrink-0 gap-1 px-1.5 py-0 text-[10px]"
                                    title="内置高危资产保护规则，禁止物理删除"
                                  >
                                    <ShieldCheckIcon className="h-3 w-3 text-emerald-600" />
                                    内置保护
                                  </Badge>
                                )}
                                <span className="truncate">{rule.note || "—"}</span>
                              </div>
                              {isRevoked && (
                                <span
                                  className="text-[11px] text-destructive/80 truncate"
                                  title={rule.revocation_reason}
                                >
                                  已由 {rule.revoked_by || "管理员"} 撤销：{rule.revocation_reason || "无原因"}
                                </span>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="text-center">
                            {isRevoked ? (
                              <Badge variant="outline" className="border-destructive/60 text-destructive text-[10px]">
                                已撤销
                              </Badge>
                            ) : (
                              <Badge
                                variant="outline"
                                className="border-emerald-400/70 text-emerald-700 dark:text-emerald-400 text-[10px]"
                              >
                                生效中
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-center">
                            <Switch
                              aria-label={`启用资产规则：${rule.pattern}`}
                              checked={rule.enabled && !isRevoked}
                              disabled={isRevoked}
                              onCheckedChange={(next) => setPendingAction({ type: "toggle", rule, nextEnabled: next })}
                            />
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center justify-end gap-0.5">
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7"
                                disabled={isRevoked}
                                title={isRevoked ? "已撤销规则不可编辑" : "编辑规则"}
                                onClick={() => openEdit(rule)}
                              >
                                <PencilIcon className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7 text-destructive hover:text-destructive"
                                disabled={isRevoked}
                                title={isRevoked ? "规则已撤销" : "撤销规则（软删除）"}
                                onClick={() => setPendingAction({ type: "revoke", rule })}
                              >
                                <ArchiveXIcon className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="audit" className="mt-4">
          <PolicyAuditLogPanel defaultResourceType="asset_intercept_rule" />
        </TabsContent>
      </Tabs>

      {/* editor sheet */}
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? "编辑资产拦截规则" : "新建资产拦截规则"}</SheetTitle>
            <SheetDescription className="text-xs">
              命中此规则的目标资产会被全局拦截，变更将写入策略审计日志
            </SheetDescription>
          </SheetHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">
            <Field label="匹配类型">
              <Select value={form.kind} onValueChange={(v) => set({ kind: v as AssetInterceptKind })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {KIND_GROUPS.map((g) => (
                    <React.Fragment key={g}>
                      <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                        {g}
                      </div>
                      {KIND_OPTIONS.filter((o) => o.group === g).map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </React.Fragment>
                  ))}
                </SelectContent>
              </Select>
            </Field>

            <Field
              label="匹配内容"
              required
              hint={
                form.kind === "cidr"
                  ? "CIDR 网段，形如 192.168.0.0/16"
                  : form.kind.startsWith("fuzzy_")
                    ? "模糊匹配：目标包含此内容即命中"
                    : "全等匹配：目标需与此内容完全一致"
              }
            >
              <Input
                placeholder={placeholder}
                value={form.pattern}
                onChange={(e) => set({ pattern: e.target.value })}
              />
            </Field>

            <Field label="备注（可选）">
              <Textarea
                placeholder="说明这条规则的用途"
                value={form.note}
                onChange={(e) => set({ note: e.target.value })}
                rows={2}
                className="resize-none"
              />
            </Field>

            <Separator />

            <div className="flex items-center gap-3">
              <Switch id="asset-rule-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              <Label htmlFor="asset-rule-enabled" className="cursor-pointer">
                启用此规则
              </Label>
            </div>

            <Field label="变更原因" required hint="必填：将与操作者和变更前后快照一同写入只读策略审计日志">
              <Textarea
                placeholder={editing ? "例如：更新网段范围以匹配新边界策略" : "例如：新增生产核心域名保护黑名单"}
                value={form.reason}
                onChange={(e) => set({ reason: e.target.value })}
                rows={2}
                className="resize-none"
              />
            </Field>
          </div>

          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button variant="outline" onClick={() => setOpen(false)}>
              取消
            </Button>
            <Button onClick={handleSave} disabled={saving || !form.reason.trim()}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      {/* revoke / toggle reason dialog */}
      <ChangeReasonDialog
        open={!!pendingAction}
        onOpenChange={(o) => !o && setPendingAction(null)}
        title={
          pendingAction?.type === "revoke"
            ? `撤销资产拦截规则「${pendingAction.rule.pattern}」`
            : pendingAction
              ? `${pendingAction.nextEnabled ? "启用" : "停用"}资产拦截规则「${pendingAction.rule.pattern}」`
              : ""
        }
        description={
          pendingAction?.type === "revoke"
            ? "撤销操作采用软删除（status=revoked），规则记录与审计链路将永久保留以供追溯，撤销后不再参与资产匹配且不可恢复。"
            : "变更规则启停状态需要填写明确的变更原因，系统会将此次操作原子写入不可变策略审计日志。"
        }
        warning={
          pendingAction?.rule.builtin && (pendingAction.type === "revoke" || !pendingAction.nextEnabled)
            ? "注意：这是一条内置高危保护规则（如 .gov / .edu）。该规则不可物理删除，停用或撤销可能扩大测试目标范围，请务必写明授权工单或审批依据。"
            : undefined
        }
        confirmLabel={
          pendingAction?.type === "revoke" ? "确认撤销规则" : pendingAction?.nextEnabled ? "确认启用" : "确认停用"
        }
        destructive={pendingAction?.type === "revoke"}
        submitting={actionSubmitting}
        onConfirm={handleConfirmPendingAction}
      />
    </div>
  );
}
