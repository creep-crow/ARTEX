"use client";

import * as React from "react";

import {
  BookmarkIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  PencilIcon,
  PlusIcon,
  TargetIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  buildExclusionChips,
  canCreateTrafficPreset,
  canEditTrafficPreset,
  countExclusions,
  getSavePresetDialogDefaults,
  hasSensitiveTrafficFilterText,
  MIME_OPTIONS,
  mimeLabel,
  type TrafficFilterState,
} from "@/lib/traffic-filters";
import type { Task, TrafficFilterPreset, TrafficFilterPresetVisibility } from "@/lib/types";
import { cn } from "@/lib/utils";

const QUICK_EXCLUDE_STATUS = ["304", "204", "404", "3xx", "4xx"];
const QUICK_EXCLUDE_MIMES = ["image", "css", "font", "media", "script"];

export interface TrafficFilterStripProps {
  filters: TrafficFilterState;
  presets: TrafficFilterPreset[];
  activePreset: TrafficFilterPreset | null;
  currentUserId?: string;
  currentUserRole?: string;
  canWritePresets?: boolean;
  tasks: Task[];
  onApplyPreset: (preset: TrafficFilterPreset) => void;
  onClearPresetSelection: () => void;
  onSavePreset: (input: {
    name: string;
    description: string;
    visibility: TrafficFilterPresetVisibility;
    overwriteId?: number;
  }) => Promise<void>;
  onRenamePreset: (preset: TrafficFilterPreset, nextName: string) => Promise<void>;
  onDuplicatePreset: (preset: TrafficFilterPreset) => Promise<void>;
  onDeletePreset: (preset: TrafficFilterPreset) => Promise<void>;
  onToggleInScope: () => void;
  onScopeTaskChange: (taskId: string) => void;
  onToggleHideStatic: () => void;
  onToggleMimeType: (mime: string) => void;
  onClearMimeTypes: () => void;
  onAddExclusion: (kind: "host" | "path" | "status" | "mime", value: string) => void;
  onRemoveExclusion: (kind: "host" | "path" | "status" | "mime", value: string) => void;
}

export function TrafficFilterStrip({
  filters,
  presets,
  activePreset,
  currentUserId,
  currentUserRole,
  canWritePresets,
  tasks,
  onApplyPreset,
  onClearPresetSelection,
  onSavePreset,
  onRenamePreset,
  onDuplicatePreset,
  onDeletePreset,
  onToggleInScope,
  onScopeTaskChange,
  onToggleHideStatic,
  onToggleMimeType,
  onClearMimeTypes,
  onAddExclusion,
  onRemoveExclusion,
}: TrafficFilterStripProps) {
  const [presetOpen, setPresetOpen] = React.useState(false);
  const [mimeOpen, setMimeOpen] = React.useState(false);
  const [excludeOpen, setExcludeOpen] = React.useState(false);

  // Save preset dialog state
  const [saveOpen, setSaveOpen] = React.useState(false);
  const [saveName, setSaveName] = React.useState("");
  const [saveDesc, setSaveDesc] = React.useState("");
  const [saveVisibility, setSaveVisibility] = React.useState<TrafficFilterPresetVisibility>("private");
  const [saveOverwrite, setSaveOverwrite] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  // Rename preset dialog state
  const [renameTarget, setRenameTarget] = React.useState<TrafficFilterPreset | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [renaming, setRenaming] = React.useState(false);

  // Exclusion popover input state
  const [exHostInput, setExHostInput] = React.useState("");
  const [exPathInput, setExPathInput] = React.useState("");
  const [exStatusInput, setExStatusInput] = React.useState("");

  const builtinPresets = React.useMemo(() => presets.filter((p) => p.builtin), [presets]);
  const customPresets = React.useMemo(() => presets.filter((p) => !p.builtin), [presets]);
  const exclusionCount = countExclusions(filters);
  const exclusionChips = React.useMemo(() => buildExclusionChips(filters), [filters]);
  const canCreatePreset = canWritePresets ?? canCreateTrafficPreset(currentUserRole);
  const canOverwriteActive = canCreatePreset && canEditTrafficPreset(activePreset, currentUserId, currentUserRole);
  const isActiveOthersShared = Boolean(activePreset && !activePreset.builtin && !canOverwriteActive);

  const openSaveDialog = () => {
    const defaults = getSavePresetDialogDefaults(activePreset, currentUserId, currentUserRole);
    setSaveOverwrite(defaults.overwrite);
    setSaveName(defaults.name);
    setSaveDesc(defaults.description);
    setSaveVisibility(defaults.visibility);
    setSaveOpen(true);
  };

  const handleSaveSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = saveName.trim();
    if (!trimmed || saving) return;
    setSaving(true);
    try {
      await onSavePreset({
        name: trimmed,
        description: saveDesc.trim(),
        visibility: saveVisibility,
        overwriteId: saveOverwrite && canOverwriteActive && activePreset ? activePreset.id : undefined,
      });
      setSaveOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const handleRenameSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget || !renameValue.trim() || renaming) return;
    setRenaming(true);
    try {
      await onRenamePreset(renameTarget, renameValue.trim());
      setRenameTarget(null);
    } finally {
      setRenaming(false);
    }
  };

  const submitHostExclusion = () => {
    const v = exHostInput.trim();
    if (!v) return;
    onAddExclusion("host", v);
    setExHostInput("");
  };

  const submitPathExclusion = () => {
    const v = exPathInput.trim();
    if (!v) return;
    onAddExclusion("path", v);
    setExPathInput("");
  };

  const submitStatusExclusion = () => {
    const v = exStatusInput.trim().toLowerCase();
    if (!v) return;
    onAddExclusion("status", v);
    setExStatusInput("");
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {/* Left: Preset selector, Save preset, and scope / static toggle pills */}
        <div className="flex flex-wrap items-center gap-2">
          <Popover open={presetOpen} onOpenChange={setPresetOpen}>
            <PopoverTrigger asChild>
              <Button
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 font-medium"
                data-testid="traffic-preset-trigger"
              >
                <BookmarkIcon className="size-3.5 text-muted-foreground" />
                <span className="max-w-[200px] truncate">筛选预设：{activePreset ? activePreset.name : "未选择"}</span>
                <ChevronDownIcon className="size-3.5 text-muted-foreground" />
              </Button>
            </PopoverTrigger>
            <PopoverContent className="w-80 p-0" align="start">
              <div className="max-h-80 overflow-y-auto p-1.5">
                {builtinPresets.length > 0 && (
                  <div className="mb-1">
                    <div className="px-2 py-1 text-[11px] font-medium text-muted-foreground">内置预设</div>
                    {builtinPresets.map((preset) => {
                      const isActive = activePreset?.id === preset.id;
                      return (
                        <div
                          key={preset.id}
                          className={cn(
                            "flex items-center gap-1 rounded-md px-2 py-1.5 text-xs hover:bg-accent",
                            isActive && "bg-accent/70",
                          )}
                        >
                          <button
                            type="button"
                            className="flex min-w-0 flex-1 items-center gap-2 text-left"
                            onClick={() => {
                              onApplyPreset(preset);
                              setPresetOpen(false);
                            }}
                          >
                            <CheckIcon className={cn("size-3.5 shrink-0", isActive ? "opacity-100" : "opacity-0")} />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate font-medium">{preset.name}</span>
                                <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                                  内置
                                </Badge>
                              </div>
                              {preset.description && (
                                <p className="truncate text-[11px] text-muted-foreground">{preset.description}</p>
                              )}
                            </div>
                          </button>
                          {canCreatePreset && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              title="复制为自定义预设"
                              aria-label={`复制预设 ${preset.name}`}
                              onClick={() => {
                                void onDuplicatePreset(preset);
                              }}
                            >
                              <CopyIcon className="size-3" />
                            </Button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                <div>
                  <div className="px-2 py-1 text-[11px] font-medium text-muted-foreground">自定义预设</div>
                  {customPresets.length === 0 ? (
                    <div className="px-2 py-3 text-center text-xs text-muted-foreground">
                      暂无自定义预设，点击「保存预设」创建
                    </div>
                  ) : (
                    customPresets.map((preset) => {
                      const isActive = activePreset?.id === preset.id;
                      const editable = canCreatePreset && canEditTrafficPreset(preset, currentUserId, currentUserRole);
                      let visibilityLabel = "私有";
                      if (preset.visibility === "shared") {
                        visibilityLabel = editable ? "共享" : "他人共享";
                      }
                      return (
                        <div
                          key={preset.id}
                          className={cn(
                            "flex items-center gap-1 rounded-md px-2 py-1.5 text-xs hover:bg-accent",
                            isActive && "bg-accent/70",
                          )}
                        >
                          <button
                            type="button"
                            className="flex min-w-0 flex-1 items-center gap-2 text-left"
                            onClick={() => {
                              onApplyPreset(preset);
                              setPresetOpen(false);
                            }}
                          >
                            <CheckIcon className={cn("size-3.5 shrink-0", isActive ? "opacity-100" : "opacity-0")} />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate font-medium">{preset.name}</span>
                                <Badge variant="outline" className="h-4 px-1 text-[10px]">
                                  {visibilityLabel}
                                </Badge>
                              </div>
                              {preset.description && (
                                <p className="truncate text-[11px] text-muted-foreground">{preset.description}</p>
                              )}
                            </div>
                          </button>
                          {editable && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              title="重命名"
                              aria-label={`重命名预设 ${preset.name}`}
                              onClick={() => {
                                setRenameTarget(preset);
                                setRenameValue(preset.name);
                                setPresetOpen(false);
                              }}
                            >
                              <PencilIcon className="size-3" />
                            </Button>
                          )}
                          {canCreatePreset && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              title={editable ? "复制预设" : "另存为我的副本"}
                              aria-label={`复制预设 ${preset.name}`}
                              onClick={() => {
                                void onDuplicatePreset(preset);
                              }}
                            >
                              <CopyIcon className="size-3" />
                            </Button>
                          )}
                          {editable && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              className="text-destructive hover:text-destructive"
                              title="删除预设"
                              aria-label={`删除预设 ${preset.name}`}
                              onClick={() => {
                                void onDeletePreset(preset);
                              }}
                            >
                              <Trash2Icon className="size-3" />
                            </Button>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
              {activePreset && (
                <div className="border-t p-1.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 w-full text-xs text-muted-foreground"
                    onClick={() => {
                      onClearPresetSelection();
                      setPresetOpen(false);
                    }}
                  >
                    取消预设选中
                  </Button>
                </div>
              )}
            </PopoverContent>
          </Popover>

          {canCreatePreset && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 text-xs font-medium"
              onClick={openSaveDialog}
              data-testid="traffic-save-preset-btn"
            >
              {isActiveOthersShared ? "另存为副本" : "保存预设"}
            </Button>
          )}

          <span className="mx-0.5 h-5 w-px bg-border" aria-hidden="true" />

          <button
            type="button"
            aria-pressed={filters.inScope}
            onClick={onToggleInScope}
            data-testid="traffic-in-scope-toggle"
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium transition-colors",
              filters.inScope
                ? "border-foreground bg-foreground/5 text-foreground"
                : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
          >
            <TargetIcon className="size-3.5" />
            <span>仅范围内</span>
          </button>

          {filters.inScope && tasks.length > 0 && (
            <Select value={filters.scopeTaskId || "all"} onValueChange={(v) => onScopeTaskChange(v === "all" ? "" : v)}>
              <SelectTrigger size="sm" className="h-7 w-40 rounded-full text-xs" aria-label="选择任务范围">
                <SelectValue placeholder="全部任务范围" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部任务范围</SelectItem>
                {tasks.map((task) => (
                  <SelectItem key={task.id} value={String(task.id)}>
                    {task.name?.trim() || task.description || `任务 #${task.id}`}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}

          <button
            type="button"
            aria-pressed={filters.hideStatic}
            onClick={onToggleHideStatic}
            data-testid="traffic-hide-static-toggle"
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium transition-colors",
              filters.hideStatic
                ? "border-foreground bg-foreground/5 text-foreground"
                : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
            )}
          >
            <span>隐藏静态资源</span>
          </button>
        </div>

        {/* Right: MIME multi-select & Exclusion rules popover */}
        <div className="flex shrink-0 items-center gap-2">
          <Popover open={mimeOpen} onOpenChange={setMimeOpen}>
            <PopoverTrigger asChild>
              <Button
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 text-xs font-medium"
                data-testid="traffic-mime-trigger"
              >
                <span>MIME 类型{filters.mimeTypes.length > 0 ? ` (${filters.mimeTypes.length})` : ""}</span>
                <ChevronDownIcon className="size-3.5 text-muted-foreground" />
              </Button>
            </PopoverTrigger>
            <PopoverContent className="w-56 p-0" align="end">
              <div className="flex items-center justify-between border-b px-3 py-2">
                <span className="text-xs font-medium text-muted-foreground">仅显示 MIME 类型</span>
                {filters.mimeTypes.length > 0 && (
                  <Button variant="ghost" size="sm" className="h-6 px-1.5 text-xs" onClick={onClearMimeTypes}>
                    清空
                  </Button>
                )}
              </div>
              <div className="max-h-64 overflow-y-auto p-1.5">
                {MIME_OPTIONS.map((opt) => {
                  const checked = filters.mimeTypes.some((m) => m.toLowerCase() === opt.value);
                  return (
                    <label
                      key={opt.value}
                      htmlFor={`traffic-mime-${opt.value}`}
                      className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-xs hover:bg-accent"
                    >
                      <Checkbox
                        id={`traffic-mime-${opt.value}`}
                        checked={checked}
                        onCheckedChange={() => onToggleMimeType(opt.value)}
                      />
                      <span>{opt.label}</span>
                    </label>
                  );
                })}
              </div>
            </PopoverContent>
          </Popover>

          <Popover open={excludeOpen} onOpenChange={setExcludeOpen}>
            <PopoverTrigger asChild>
              <Button
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 text-xs font-medium"
                data-testid="traffic-exclude-trigger"
              >
                <span>排除规则</span>
                {exclusionCount > 0 && (
                  <span className="rounded-full bg-muted px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-foreground">
                    {exclusionCount}
                  </span>
                )}
              </Button>
            </PopoverTrigger>
            <PopoverContent className="w-96 space-y-3 p-3" align="end">
              <div className="text-xs font-medium text-foreground">添加排除规则</div>

              <div className="space-y-1.5">
                <Label htmlFor="exclude-host-input" className="text-xs text-muted-foreground">
                  排除 Host（子串）
                </Label>
                <div className="flex gap-1.5">
                  <Input
                    id="exclude-host-input"
                    placeholder="如 cdn.acme.com"
                    value={exHostInput}
                    onChange={(e) => setExHostInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        submitHostExclusion();
                      }
                    }}
                    className="h-8 text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 shrink-0"
                    onClick={submitHostExclusion}
                  >
                    <PlusIcon className="size-3.5" />
                    添加
                  </Button>
                </div>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="exclude-path-input" className="text-xs text-muted-foreground">
                  排除路径（子串）
                </Label>
                <div className="flex gap-1.5">
                  <Input
                    id="exclude-path-input"
                    placeholder="如 /metrics 或 /static/"
                    value={exPathInput}
                    onChange={(e) => setExPathInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        submitPathExclusion();
                      }
                    }}
                    className="h-8 text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 shrink-0"
                    onClick={submitPathExclusion}
                  >
                    <PlusIcon className="size-3.5" />
                    添加
                  </Button>
                </div>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="exclude-status-input" className="text-xs text-muted-foreground">
                  排除状态码（精确值或分段，如 304 / 3xx）
                </Label>
                <div className="flex gap-1.5">
                  <Input
                    id="exclude-status-input"
                    placeholder="如 304 或 4xx"
                    value={exStatusInput}
                    onChange={(e) => setExStatusInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        submitStatusExclusion();
                      }
                    }}
                    className="h-8 text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 shrink-0"
                    onClick={submitStatusExclusion}
                  >
                    <PlusIcon className="size-3.5" />
                    添加
                  </Button>
                </div>
                <div className="flex flex-wrap gap-1 pt-0.5">
                  {QUICK_EXCLUDE_STATUS.map((code) => {
                    const active = filters.excludeStatus.some((s) => s.toLowerCase() === code);
                    return (
                      <button
                        key={code}
                        type="button"
                        onClick={() => (active ? onRemoveExclusion("status", code) : onAddExclusion("status", code))}
                        className={cn(
                          "rounded-md border px-2 py-0.5 text-[11px] transition-colors",
                          active
                            ? "border-foreground bg-foreground/10 font-medium text-foreground"
                            : "border-border text-muted-foreground hover:bg-accent",
                        )}
                      >
                        {code}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-xs text-muted-foreground">排除 MIME 类型</div>
                <div className="flex flex-wrap gap-1">
                  {QUICK_EXCLUDE_MIMES.map((mime) => {
                    const active = filters.excludeMimes.some((m) => m.toLowerCase() === mime);
                    return (
                      <button
                        key={mime}
                        type="button"
                        onClick={() => (active ? onRemoveExclusion("mime", mime) : onAddExclusion("mime", mime))}
                        className={cn(
                          "rounded-md border px-2 py-0.5 text-[11px] transition-colors",
                          active
                            ? "border-foreground bg-foreground/10 font-medium text-foreground"
                            : "border-border text-muted-foreground hover:bg-accent",
                        )}
                      >
                        {mimeLabel(mime)}
                      </button>
                    );
                  })}
                </div>
              </div>

              {exclusionChips.length > 0 && (
                <div className="space-y-1.5 border-t pt-2">
                  <div className="text-[11px] font-medium text-muted-foreground">
                    已生效排除项（{exclusionChips.length}）
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {exclusionChips.map((chip) => (
                      <span
                        key={`${chip.kind}:${chip.value}`}
                        className="inline-flex items-center gap-1 rounded-md border bg-muted/40 px-2 py-0.5 text-[11px] text-foreground"
                      >
                        <span>{chip.label}</span>
                        <button
                          type="button"
                          aria-label={`移除 ${chip.label}`}
                          className="text-muted-foreground hover:text-foreground"
                          onClick={() => onRemoveExclusion(chip.kind, chip.value)}
                        >
                          <XIcon className="size-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </PopoverContent>
          </Popover>
        </div>
      </div>

      {/* Save Preset Dialog */}
      <Dialog open={saveOpen} onOpenChange={setSaveOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleSaveSubmit(e)}>
            <DialogHeader>
              <DialogTitle>保存流量筛选预设</DialogTitle>
              <DialogDescription>
                将当前筛选条件保存到服务端数据库；可分享网址默认不会包含搜索词与正文检索原文。
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3 py-4">
              {canOverwriteActive && activePreset && (
                <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs">
                  <Checkbox
                    id="preset-overwrite-active"
                    checked={saveOverwrite}
                    onCheckedChange={(checked) => {
                      const next = checked === true;
                      setSaveOverwrite(next);
                      if (next) {
                        setSaveName(activePreset.name);
                        setSaveDesc(activePreset.description);
                        setSaveVisibility(activePreset.visibility);
                      } else {
                        setSaveName(`${activePreset.name} (副本)`);
                        setSaveVisibility("private");
                      }
                    }}
                  />
                  <label htmlFor="preset-overwrite-active" className="cursor-pointer">
                    更新当前预设「{activePreset.name}」（取消勾选则另存为新预设）
                  </label>
                </div>
              )}
              {isActiveOthersShared && activePreset && (
                <div
                  className="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
                  data-testid="preset-save-copy-notice"
                >
                  当前应用的是他人共享预设「{activePreset.name}」（只读），将默认另存为当前账号的新预设副本。
                </div>
              )}
              <div className="space-y-1.5">
                <Label htmlFor="traffic-preset-name">预设名称</Label>
                <Input
                  id="traffic-preset-name"
                  placeholder="例如：目标 API 排查"
                  value={saveName}
                  onChange={(e) => setSaveName(e.target.value)}
                  maxLength={120}
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="traffic-preset-desc">说明（可选）</Label>
                <Input
                  id="traffic-preset-desc"
                  placeholder="简要说明该预设的适用场景"
                  value={saveDesc}
                  onChange={(e) => setSaveDesc(e.target.value)}
                  maxLength={500}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="traffic-preset-visibility">共享范围</Label>
                <Select
                  value={saveVisibility}
                  onValueChange={(v) => setSaveVisibility(v === "shared" ? "shared" : "private")}
                >
                  <SelectTrigger id="traffic-preset-visibility" data-testid="traffic-preset-visibility-select">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="private">仅当前账号可见（默认）</SelectItem>
                    <SelectItem value="shared">工作区共享（实例内已登录用户可见）</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-[11px] text-muted-foreground">
                  {saveVisibility === "shared"
                    ? "工作区共享预设对当前实例的其他已登录用户可见，仅创建者可修改或删除。"
                    : "私有预设仅当前账号可见与管理，不会出现在其他账号的预设列表中。"}
                </p>
              </div>
              {hasSensitiveTrafficFilterText(filters) && (
                <div
                  className={cn(
                    "rounded-md border px-3 py-2 text-xs",
                    saveVisibility === "shared"
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                      : "border-border bg-muted/40 text-muted-foreground",
                  )}
                >
                  {saveVisibility === "shared"
                    ? "注意：当前筛选包含搜索词或正文检索文本，选择「工作区共享」后这些文本将对当前实例的其他已登录用户可见（不会写入页面网址）。"
                    : "当前筛选包含搜索词或正文检索文本：保存后会写入服务端数据库（仅当前账号可见），且默认不会写入可分享的页面网址。"}
                </div>
              )}
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setSaveOpen(false)} disabled={saving}>
                取消
              </Button>
              <Button type="submit" disabled={!saveName.trim() || saving}>
                {saving ? "保存中…" : saveOverwrite ? "更新预设" : "保存预设"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Rename Custom Preset Dialog */}
      <Dialog open={renameTarget !== null} onOpenChange={(open) => !open && setRenameTarget(null)}>
        <DialogContent className="sm:max-w-sm">
          <form onSubmit={(e) => void handleRenameSubmit(e)}>
            <DialogHeader>
              <DialogTitle>重命名筛选预设</DialogTitle>
            </DialogHeader>
            <div className="py-4">
              <Input
                aria-label="新筛选预设名称"
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                placeholder="输入新预设名称"
                maxLength={120}
                required
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setRenameTarget(null)} disabled={renaming}>
                取消
              </Button>
              <Button type="submit" disabled={!renameValue.trim() || renaming}>
                {renaming ? "保存中…" : "确认重命名"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
