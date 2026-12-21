"use client";

import * as React from "react";

import { EyeIcon, EyeOffIcon, PlusIcon, Trash2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  inferScopeType,
  isSensitiveRewriteKey,
  REWRITE_ACTION_OPTIONS,
  REWRITE_SECTION_OPTIONS,
} from "@/lib/rewrite-rules";
import type { ProxyRewriteAction, ProxyRewriteRuleInput, ProxyRewriteSection } from "@/lib/types";

export function TaskRewriteRulesEditor({
  value,
  onChange,
}: {
  value: ProxyRewriteRuleInput[];
  onChange: (v: ProxyRewriteRuleInput[]) => void;
}) {
  const [revealed, setRevealed] = React.useState<Set<number>>(() => new Set());

  function update(i: number, patch: Partial<ProxyRewriteRuleInput>) {
    onChange(value.map((r, idx) => (idx === i ? { ...r, ...patch } : r)));
  }

  function remove(i: number) {
    onChange(value.filter((_, idx) => idx !== i));
  }

  function add() {
    onChange([
      ...value,
      {
        name: "",
        priority: (value.length + 1) * 10,
        enabled: true,
        scope_type: "exact_host",
        scope_pattern: "",
        methods: [],
        section: "request_header",
        action: "set",
        match_key: "Cookie",
        match_mode: "string",
        match_pattern: "",
        replace_value: "",
      },
    ]);
  }

  return (
    <div className="grid gap-2">
      {value.map((r, i) => {
        const isSecret = isSensitiveRewriteKey(r.section, r.match_key);
        const isRevealed = revealed.has(i);
        const isBody = r.section === "request_body" || r.section === "response_body";
        return (
          // biome-ignore lint/suspicious/noArrayIndexKey: unsaved draft rows are controlled by index
          <div key={i} className="grid gap-2 rounded-md border bg-muted/20 p-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="min-w-36 flex-1 font-mono text-xs"
                placeholder="作用范围 Host (如 staging.acme.com / *.acme.com)"
                value={r.scope_pattern}
                onChange={(e) => {
                  const val = e.target.value;
                  update(i, { scope_pattern: val, scope_type: inferScopeType(val, r.scope_type) });
                }}
              />
              <NativeSelect
                size="sm"
                className="w-24 shrink-0"
                value={r.section}
                onChange={(e) => update(i, { section: e.target.value as ProxyRewriteSection })}
              >
                {REWRITE_SECTION_OPTIONS.map((o) => (
                  <NativeSelectOption key={o.value} value={o.value}>
                    {o.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <NativeSelect
                size="sm"
                className="w-28 shrink-0"
                value={r.action}
                onChange={(e) => update(i, { action: e.target.value as ProxyRewriteAction })}
              >
                {REWRITE_ACTION_OPTIONS.map((o) => (
                  <NativeSelectOption key={o.value} value={o.value}>
                    {o.shortLabel}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="size-8 shrink-0 text-destructive hover:text-destructive"
                aria-label="删除此替换规则"
                onClick={() => remove(i)}
              >
                <Trash2Icon className="size-4" />
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {!isBody ? (
                <Input
                  className="w-40 shrink-0 font-mono text-xs"
                  placeholder={r.section === "request_query" ? "参数名" : "Header 名称"}
                  value={r.match_key}
                  onChange={(e) => update(i, { match_key: e.target.value })}
                />
              ) : (
                <Input
                  className="w-40 shrink-0 font-mono text-xs"
                  placeholder="匹配内容"
                  value={r.match_pattern}
                  onChange={(e) => update(i, { match_pattern: e.target.value })}
                />
              )}
              {r.action !== "remove" ? (
                <div className="relative min-w-44 flex-1">
                  <Input
                    type={isSecret && !isRevealed ? "password" : "text"}
                    autoComplete="off"
                    className="pr-8 font-mono text-xs"
                    placeholder="值（如 sid=staging-a 或 Bearer ...）"
                    value={r.replace_value}
                    onChange={(e) => update(i, { replace_value: e.target.value })}
                  />
                  {isSecret ? (
                    <button
                      type="button"
                      aria-label={isRevealed ? "隐藏值" : "显示值"}
                      className="absolute inset-y-0 right-0 flex items-center px-2 text-muted-foreground hover:text-foreground"
                      onClick={() =>
                        setRevealed((prev) => {
                          const next = new Set(prev);
                          if (next.has(i)) next.delete(i);
                          else next.add(i);
                          return next;
                        })
                      }
                    >
                      {isRevealed ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                    </button>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        );
      })}
      <Button type="button" size="sm" variant="outline" className="w-fit" onClick={add}>
        <PlusIcon className="size-4" /> 添加一条替换规则
      </Button>
    </div>
  );
}
