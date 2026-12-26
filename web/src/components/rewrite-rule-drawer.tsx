"use client";

import * as React from "react";

import { EyeIcon, EyeOffIcon, Loader2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useUnsavedCloseGuard } from "@/hooks/use-unsaved-close-guard";
import {
  applyRewriteRuleKeyChange,
  applyRewriteRuleSectionChange,
  buildRewriteRuleUpdatePayload,
  createRevealRequestGuard,
  inferScopeType,
  isSensitiveRewriteKey,
  isSensitiveRewriteRule,
  REWRITE_ACTION_OPTIONS,
  REWRITE_HTTP_METHODS,
  REWRITE_MATCH_MODE_OPTIONS,
  REWRITE_SCOPE_OPTIONS,
  REWRITE_SECTION_OPTIONS,
  sanitizeRewriteRuleFields,
  validateRewriteRuleClient,
} from "@/lib/rewrite-rules";
import type {
  ProxyRewriteAction,
  ProxyRewriteMatchMode,
  ProxyRewriteRule,
  ProxyRewriteRuleInput,
  ProxyRewriteRuleRevealResp,
  ProxyRewriteRuleUpdateInput,
  ProxyRewriteScopeType,
  ProxyRewriteSection,
} from "@/lib/types";
import { cn } from "@/lib/utils";

interface RewriteRuleDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: ProxyRewriteRule | null;
  defaultPriority?: number;
  titlePrefix?: string;
  onReveal?: (id: number) => Promise<ProxyRewriteRuleRevealResp>;
  onSubmit: (input: ProxyRewriteRuleUpdateInput) => Promise<void>;
}

const EMPTY_FORM: ProxyRewriteRuleInput = {
  name: "",
  priority: 10,
  enabled: true,
  scope_type: "exact_host",
  scope_pattern: "",
  methods: [],
  section: "request_header",
  action: "set",
  match_key: "",
  match_mode: "string",
  match_pattern: "",
  replace_value: "",
};

export function RewriteRuleDrawer({
  open,
  onOpenChange,
  editing,
  defaultPriority = 10,
  titlePrefix,
  onReveal,
  onSubmit,
}: RewriteRuleDrawerProps) {
  const [form, setForm] = React.useState<ProxyRewriteRuleInput>(EMPTY_FORM);
  const [showSecret, setShowSecret] = React.useState(false);
  const [revealing, setRevealing] = React.useState(false);
  const [secretLoaded, setSecretLoaded] = React.useState(false);
  const [dirty, setDirty] = React.useState({ matchPattern: false, replaceValue: false });
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const [revealGuard] = React.useState(createRevealRequestGuard);
  const dirtyRef = React.useRef(dirty);

  const updateDirty = (
    updater: (prev: { matchPattern: boolean; replaceValue: boolean }) => {
      matchPattern: boolean;
      replaceValue: boolean;
    },
  ) => {
    setDirty((prev) => {
      const next = updater(prev);
      dirtyRef.current = next;
      return next;
    });
  };

  React.useEffect(() => {
    revealGuard.invalidate();
    setRevealing(false);
    dirtyRef.current = { matchPattern: false, replaceValue: false };
    if (!open) {
      // Clear form state immediately on close so sensitive drafts do not linger in memory.
      setForm(EMPTY_FORM);
      setShowSecret(false);
      setSecretLoaded(false);
      setDirty({ matchPattern: false, replaceValue: false });
      setError("");
      return () => {
        revealGuard.invalidate();
      };
    }
    setError("");
    setShowSecret(false);
    setSecretLoaded(false);
    setDirty({ matchPattern: false, replaceValue: false });
    if (editing) {
      setForm({
        name: editing.name,
        priority: editing.priority,
        enabled: editing.enabled,
        scope_type: editing.scope_type,
        scope_pattern: editing.scope_pattern,
        methods: [...(editing.methods ?? [])],
        section: editing.section,
        action: editing.action,
        match_key: editing.match_key,
        match_mode: editing.match_mode || "string",
        match_pattern: editing.match_pattern,
        replace_value: editing.replace_value,
      });
    } else {
      setForm({ ...EMPTY_FORM, priority: defaultPriority });
    }
    return () => {
      revealGuard.invalidate();
    };
  }, [open, editing, defaultPriority, revealGuard]);

  const isHeader = form.section === "request_header" || form.section === "response_header";
  const isQuery = form.section === "request_query";
  const isBody = form.section === "request_body" || form.section === "response_body";
  const needsKey = isHeader || isQuery;
  const showMatchPattern = form.action === "replace" || (isBody && form.action === "remove");
  const showValue = form.action !== "remove";
  const isSecret = isSensitiveRewriteKey(form.section, form.match_key);
  const editingSensitive = Boolean(
    editing &&
      isSensitiveRewriteRule(editing) &&
      editing.section === form.section &&
      isSensitiveRewriteKey(form.section, form.match_key),
  );
  const hasStoredReplaceValue = Boolean(
    editingSensitive && editing?.has_replace_value && !dirty.replaceValue && !secretLoaded,
  );
  const hasStoredMatchPattern = Boolean(
    editingSensitive && editing?.has_match_pattern && !dirty.matchPattern && !secretLoaded,
  );

  const scopePlaceholder =
    REWRITE_SCOPE_OPTIONS.find((o) => o.value === form.scope_type)?.placeholder ?? "api.acme.com";

  const hasUnsavedChanges = React.useMemo(() => {
    if (!open) return false;
    const base: ProxyRewriteRuleInput = editing
      ? {
          name: editing.name,
          priority: editing.priority,
          enabled: editing.enabled,
          scope_type: editing.scope_type,
          scope_pattern: editing.scope_pattern,
          methods: [...(editing.methods ?? [])],
          section: editing.section,
          action: editing.action,
          match_key: editing.match_key,
          match_mode: editing.match_mode || "string",
          match_pattern: editing.match_pattern,
          replace_value: editing.replace_value,
        }
      : { ...EMPTY_FORM, priority: defaultPriority };
    const formMethods = form.methods ?? [];
    const baseMethods = base.methods ?? [];
    const methodsChanged =
      formMethods.length !== baseMethods.length || formMethods.some((m, i) => m !== baseMethods[i]);
    if (
      form.name !== base.name ||
      form.priority !== base.priority ||
      form.enabled !== base.enabled ||
      form.scope_type !== base.scope_type ||
      form.scope_pattern !== base.scope_pattern ||
      methodsChanged ||
      form.section !== base.section ||
      form.action !== base.action ||
      form.match_key !== base.match_key ||
      (form.match_mode || "string") !== (base.match_mode || "string")
    ) {
      return true;
    }
    if (editingSensitive) {
      return dirty.matchPattern || dirty.replaceValue;
    }
    return form.match_pattern !== base.match_pattern || form.replace_value !== base.replace_value;
  }, [open, editing, defaultPriority, form, editingSensitive, dirty.matchPattern, dirty.replaceValue]);

  const closeGuard = useUnsavedCloseGuard({
    dirty: hasUnsavedChanges,
    onOpen: () => onOpenChange(true),
    onClose: () => {
      revealGuard.invalidate();
      setRevealing(false);
      onOpenChange(false);
    },
  });

  const toggleMethod = (m: string) => {
    setForm((prev) => {
      const cur = prev.methods ?? [];
      const next = cur.includes(m) ? cur.filter((x) => x !== m) : [...cur, m];
      return { ...prev, methods: next };
    });
  };

  const handleToggleReveal = async () => {
    if (showSecret) {
      revealGuard.invalidate();
      setRevealing(false);
      setShowSecret(false);
      return;
    }
    if (editing && editingSensitive && !secretLoaded && onReveal) {
      const token = revealGuard.begin();
      setRevealing(true);
      setError("");
      try {
        const revealed = await onReveal(editing.id);
        if (!revealGuard.isCurrent(token)) {
          return;
        }
        const latestDirty = dirtyRef.current;
        setForm((prev) => ({
          ...prev,
          match_pattern: latestDirty.matchPattern ? prev.match_pattern : revealed.match_pattern,
          replace_value: latestDirty.replaceValue ? prev.replace_value : revealed.replace_value,
        }));
        setSecretLoaded(true);
        setShowSecret(true);
      } catch (err) {
        if (!revealGuard.isCurrent(token)) {
          return;
        }
        setError(`获取敏感值失败：${(err as Error).message}`);
      } finally {
        if (revealGuard.isCurrent(token)) {
          setRevealing(false);
        }
      }
      return;
    }
    setShowSecret(true);
  };

  const handleSectionChange = (section: ProxyRewriteSection) => {
    const transition = applyRewriteRuleSectionChange(
      { form, showSecret, revealing, secretLoaded, dirty: dirtyRef.current },
      section,
    );
    if (transition.invalidatedReveal) {
      revealGuard.invalidate();
    }
    setRevealing(transition.revealing);
    setShowSecret(transition.showSecret);
    setSecretLoaded(transition.secretLoaded);
    dirtyRef.current = transition.dirty;
    setDirty(transition.dirty);
    setForm(transition.form);
  };

  const handleMatchKeyChange = (nextKey: string) => {
    const transition = applyRewriteRuleKeyChange(
      { form, showSecret, revealing, secretLoaded, dirty: dirtyRef.current },
      nextKey,
    );
    if (transition.invalidatedReveal) {
      revealGuard.invalidate();
    }
    setRevealing(transition.revealing);
    setShowSecret(transition.showSecret);
    setSecretLoaded(transition.secretLoaded);
    dirtyRef.current = transition.dirty;
    setDirty(transition.dirty);
    setForm(transition.form);
  };

  const handleActionChange = (action: ProxyRewriteAction) => {
    revealGuard.invalidate();
    setRevealing(false);
    setShowSecret(false);
    setForm((p) => sanitizeRewriteRuleFields({ ...p, action }));
    if (action === "remove") {
      setSecretLoaded(false);
      updateDirty((d) => ({ ...d, replaceValue: true, matchPattern: isBody ? d.matchPattern : true }));
    } else if (action === "set" || action === "add") {
      updateDirty((d) => ({ ...d, matchPattern: true }));
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const sanitized = sanitizeRewriteRuleFields(form);
    const validationErr = validateRewriteRuleClient(sanitized);
    if (validationErr) {
      setError(validationErr);
      return;
    }
    setSaving(true);
    setError("");
    try {
      const payload = buildRewriteRuleUpdatePayload(sanitized, editing, dirty, defaultPriority);
      await onSubmit(payload);
      closeGuard.closeImmediately();
    } catch (err) {
      setError((err as Error).message || "保存失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={closeGuard.handleOpenChange}>
      <SheetContent className="flex w-full! max-w-none! flex-col gap-0 p-0 sm:w-[440px]! sm:max-w-[440px]!">
        <SheetHeader className="border-b px-6 py-4">
          <SheetTitle className="text-base">
            {titlePrefix ? `${titlePrefix} · ` : ""}
            {editing ? "编辑替换规则" : "新建替换规则"}
          </SheetTitle>
          <SheetDescription className="text-xs">
            必须指定 Host 或 URL 作用范围；保存后立即热重载到运行中的代理，无需重启。
          </SheetDescription>
        </SheetHeader>

        <form id="rewrite-rule-form" onSubmit={handleSave} className="flex-1 space-y-4 overflow-y-auto px-6 py-5">
          {error ? (
            <div className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {error}
            </div>
          ) : null}

          <div className="space-y-1.5">
            <Label htmlFor="rw-name" className="text-xs">
              规则名称
            </Label>
            <Input
              id="rw-name"
              placeholder="例如：Acme API Bearer 认证"
              value={form.name}
              onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))}
            />
          </div>

          <div className="grid grid-cols-5 gap-3">
            <div className="col-span-2 space-y-1.5">
              <Label htmlFor="rw-scope-type" className="text-xs">
                范围类型
              </Label>
              <NativeSelect
                id="rw-scope-type"
                className="w-full"
                value={form.scope_type}
                onChange={(e) => setForm((p) => ({ ...p, scope_type: e.target.value as ProxyRewriteScopeType }))}
              >
                {REWRITE_SCOPE_OPTIONS.map((o) => (
                  <NativeSelectOption key={o.value} value={o.value}>
                    {o.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            <div className="col-span-3 space-y-1.5">
              <Label htmlFor="rw-scope-pattern" className="text-xs">
                作用范围 (Host / URL 正则)
              </Label>
              <Input
                id="rw-scope-pattern"
                className="font-mono text-xs"
                placeholder={scopePlaceholder}
                value={form.scope_pattern}
                onChange={(e) => {
                  const val = e.target.value;
                  setForm((p) => ({
                    ...p,
                    scope_pattern: val,
                    scope_type: inferScopeType(val, p.scope_type),
                  }));
                }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="rw-section" className="text-xs">
                作用位置
              </Label>
              <NativeSelect
                id="rw-section"
                className="w-full"
                value={form.section}
                onChange={(e) => handleSectionChange(e.target.value as ProxyRewriteSection)}
              >
                {REWRITE_SECTION_OPTIONS.map((o) => (
                  <NativeSelectOption key={o.value} value={o.value}>
                    {o.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rw-action" className="text-xs">
                动作
              </Label>
              <NativeSelect
                id="rw-action"
                className="w-full"
                value={form.action}
                onChange={(e) => handleActionChange(e.target.value as ProxyRewriteAction)}
              >
                {REWRITE_ACTION_OPTIONS.map((o) => (
                  <NativeSelectOption key={o.value} value={o.value}>
                    {o.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
          </div>

          {needsKey ? (
            <div className="space-y-1.5">
              <Label htmlFor="rw-key" className="text-xs">
                {isHeader ? "Header 名称" : "查询参数名"}
                {form.action === "replace" ? "（可选，留空=匹配全部）" : ""}
              </Label>
              <Input
                id="rw-key"
                className="font-mono text-xs"
                placeholder={isHeader ? "Authorization / Cookie / X-Bug-Bounty" : "debug / token"}
                value={form.match_key}
                onChange={(e) => handleMatchKeyChange(e.target.value)}
              />
            </div>
          ) : null}

          {showMatchPattern ? (
            <div className="grid grid-cols-5 gap-3">
              <div className="col-span-2 space-y-1.5">
                <Label htmlFor="rw-match-mode" className="text-xs">
                  匹配模式
                </Label>
                <NativeSelect
                  id="rw-match-mode"
                  className="w-full"
                  value={form.match_mode}
                  onChange={(e) => setForm((p) => ({ ...p, match_mode: e.target.value as ProxyRewriteMatchMode }))}
                >
                  {REWRITE_MATCH_MODE_OPTIONS.map((o) => (
                    <NativeSelectOption key={o.value} value={o.value}>
                      {o.label}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
              <div className="col-span-3 space-y-1.5">
                <Label htmlFor="rw-match-pattern" className="text-xs">
                  匹配内容
                </Label>
                <Input
                  id="rw-match-pattern"
                  type={isSecret && !showSecret ? "password" : "text"}
                  autoComplete="off"
                  className="font-mono text-xs"
                  placeholder={
                    hasStoredMatchPattern
                      ? "已保存敏感匹配内容（留空保持不变）"
                      : form.match_mode === "regex"
                        ? "正则表达式，如 token=[a-z0-9]+"
                        : "待替换子串"
                  }
                  value={form.match_pattern}
                  onChange={(e) => {
                    updateDirty((d) => ({ ...d, matchPattern: true }));
                    setForm((p) => ({ ...p, match_pattern: e.target.value }));
                  }}
                />
              </div>
            </div>
          ) : null}

          {showValue ? (
            <div className="space-y-1.5">
              <Label htmlFor="rw-value" className="text-xs">
                {form.action === "replace" ? "替换为" : "值"}
                {isSecret ? <span className="ml-1.5 text-[11px] text-muted-foreground">(敏感凭据默认掩码)</span> : null}
              </Label>
              {isBody ? (
                <Textarea
                  id="rw-value"
                  rows={3}
                  className="font-mono text-xs"
                  placeholder="替换后的正文内容"
                  value={form.replace_value}
                  onChange={(e) => {
                    updateDirty((d) => ({ ...d, replaceValue: true }));
                    setForm((p) => ({ ...p, replace_value: e.target.value }));
                  }}
                />
              ) : (
                <div className="relative">
                  <Input
                    id="rw-value"
                    type={isSecret && !showSecret ? "password" : "text"}
                    autoComplete="off"
                    className={cn("font-mono text-xs", isSecret && "pr-9")}
                    placeholder={
                      hasStoredReplaceValue
                        ? "已保存敏感凭据（留空保持不变）"
                        : isHeader
                          ? "Bearer eyJhbGciOi..."
                          : "值"
                    }
                    value={form.replace_value}
                    onChange={(e) => {
                      updateDirty((d) => ({ ...d, replaceValue: true }));
                      setForm((p) => ({ ...p, replace_value: e.target.value }));
                    }}
                  />
                  {isSecret ? (
                    <button
                      type="button"
                      disabled={revealing}
                      aria-label={showSecret ? "隐藏敏感值" : "显示敏感值"}
                      className="absolute inset-y-0 right-0 flex items-center px-2.5 text-muted-foreground hover:text-foreground disabled:opacity-50"
                      onClick={() => void handleToggleReveal()}
                    >
                      {revealing ? (
                        <Loader2Icon className="size-4 animate-spin" />
                      ) : showSecret ? (
                        <EyeOffIcon className="size-4" />
                      ) : (
                        <EyeIcon className="size-4" />
                      )}
                    </button>
                  ) : null}
                </div>
              )}
            </div>
          ) : null}

          <div className="space-y-1.5">
            <Label className="text-xs">HTTP 方法过滤（可选，不选=全部方法）</Label>
            <div className="flex flex-wrap gap-1.5">
              {REWRITE_HTTP_METHODS.map((m) => {
                const active = (form.methods ?? []).includes(m);
                return (
                  <button
                    key={m}
                    type="button"
                    onClick={() => toggleMethod(m)}
                    className={cn(
                      "rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium transition-colors",
                      active
                        ? "border-primary bg-primary text-primary-foreground"
                        : "border-border bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground",
                    )}
                  >
                    {m}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-2 items-end gap-3 border-t pt-4">
            <div className="space-y-1.5">
              <Label htmlFor="rw-priority" className="text-xs">
                优先级（数值越小越先执行）
              </Label>
              <Input
                id="rw-priority"
                type="number"
                min={1}
                className="font-mono text-xs"
                value={String(form.priority)}
                onChange={(e) => setForm((p) => ({ ...p, priority: Number(e.target.value) || 0 }))}
              />
            </div>
            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <Label htmlFor="rw-enabled" className="text-xs font-normal text-muted-foreground">
                保存后立即启用
              </Label>
              <Switch
                id="rw-enabled"
                checked={form.enabled}
                onCheckedChange={(checked) => setForm((p) => ({ ...p, enabled: checked }))}
              />
            </div>
          </div>
        </form>

        <SheetFooter className="flex-row justify-end gap-2 border-t bg-muted/30 px-6 py-4">
          <Button type="button" variant="outline" onClick={() => void closeGuard.requestClose()} disabled={saving}>
            取消
          </Button>
          <Button type="submit" form="rewrite-rule-form" disabled={saving}>
            {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
            保存规则
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
