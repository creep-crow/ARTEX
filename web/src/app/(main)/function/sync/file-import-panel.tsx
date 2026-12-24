"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertCircleIcon,
  AlertTriangleIcon,
  CheckCircle2Icon,
  FileTextIcon,
  Loader2Icon,
  UploadIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PermissionNotice } from "@/components/permissions/permission-guard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import {
  type AssetImportInputSnapshot,
  type AssetImportPreviewState,
  type AssetImportSourceMode,
  applyAssetImportFailure,
  applyAssetImportSuccess,
  beginAssetImportRequest,
  canCommitAssetImport,
  computeAssetImportFingerprint,
  getChangedImportFields,
  INITIAL_ASSET_IMPORT_PREVIEW_STATE,
  isAssetImportPreviewStale,
  resetAssetImportPreview,
  toAssetImportFileIdentity,
} from "@/lib/asset-import-guard";
import { summarizeAssetImportCommit } from "@/lib/asset-import-result";
import { formatRoleLabel } from "@/lib/auth";
import type { AssetImportFormat, Company } from "@/lib/types";
import { cn } from "@/lib/utils";
import { resolveAssetsPermissions } from "@/lib/workflow-permissions";

const STALE_FIELD_CLASS =
  "border-amber-400 ring-2 ring-amber-100 focus-visible:border-amber-500 focus-visible:ring-amber-100 dark:border-amber-500/80 dark:ring-amber-950/60";

const FORMAT_OPTIONS: { value: AssetImportFormat; label: string }[] = [
  { value: "auto", label: "自动识别" },
  { value: "openapi", label: "OpenAPI 3.0 / 3.1" },
  { value: "swagger", label: "Swagger 2.0" },
  { value: "postman", label: "Postman v2.1" },
  { value: "urls", label: "URL 列表" },
  { value: "csv", label: "CSV 列表" },
];

const METHOD_BADGE_STYLES: Record<string, string> = {
  GET: "border-emerald-200/80 bg-emerald-50 text-emerald-700 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300",
  POST: "border-blue-200/80 bg-blue-50 text-blue-700 dark:border-blue-800/70 dark:bg-blue-950/50 dark:text-blue-300",
  PUT: "border-amber-200/80 bg-amber-50 text-amber-700 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-300",
  PATCH:
    "border-amber-200/80 bg-amber-50 text-amber-700 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-300",
  DELETE: "border-rose-200/80 bg-rose-50 text-rose-700 dark:border-rose-800/70 dark:bg-rose-950/50 dark:text-rose-300",
};

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const PREVIEW_PAGE_SIZE = 100;

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function FileImportPanel() {
  const currentUser = useCurrentUser();
  const { canWriteAssets, isReadOnly } = resolveAssetsPermissions(currentUser, currentUser.loading);

  const [sourceMode, setSourceMode] = React.useState<AssetImportSourceMode>("file");
  const [file, setFile] = React.useState<File | null>(null);
  const [fileSelectionId, setFileSelectionId] = React.useState(0);
  const [pasteText, setPasteText] = React.useState("");
  const [remoteUrl, setRemoteUrl] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [format, setFormat] = React.useState<AssetImportFormat>("auto");
  const [companyId, setCompanyId] = React.useState<string>("none");
  const [companies, setCompanies] = React.useState<Company[]>([]);

  const [dragActive, setDragActive] = React.useState(false);
  const [parsing, setParsing] = React.useState(false);
  const [committing, setCommitting] = React.useState(false);
  const [previewState, setPreviewState] = React.useState<AssetImportPreviewState>(INITIAL_ASSET_IMPORT_PREVIEW_STATE);
  const [visibleLimit, setVisibleLimit] = React.useState(PREVIEW_PAGE_SIZE);

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const fileSelectionSeqRef = React.useRef(0);
  const previewStateRef = React.useRef<AssetImportPreviewState>(INITIAL_ASSET_IMPORT_PREVIEW_STATE);

  const updatePreviewState = React.useCallback((next: AssetImportPreviewState) => {
    previewStateRef.current = next;
    setPreviewState(next);
  }, []);

  const { preview, previewFingerprint, previewSnapshot } = previewState;

  React.useEffect(() => {
    api
      .companies()
      .then(setCompanies)
      .catch(() => {
        // Non-blocking: company selection is optional.
      });
  }, []);

  const selectedCompanyId = companyId !== "none" ? Number(companyId) : 0;

  const hasSourceInput =
    (sourceMode === "file" && !!file) ||
    (sourceMode === "paste" && pasteText.trim().length > 0) ||
    (sourceMode === "url" && remoteUrl.trim().length > 0);

  const runImport = React.useCallback(
    async (
      dryRun: boolean,
      override?: {
        file?: File | null;
        fileSelectionId?: number;
        mode?: AssetImportSourceMode;
      },
    ) => {
      if (!canWriteAssets) return;
      const mode = override?.mode ?? sourceMode;
      const activeFile = override?.file !== undefined ? override.file : file;
      const activeFileSelectionId =
        override?.fileSelectionId !== undefined ? override.fileSelectionId : fileSelectionId;

      if (mode === "file" && !activeFile) {
        toast.error("请先选择或拖拽要导入的文件");
        return;
      }
      if (mode === "paste" && !pasteText.trim()) {
        toast.error("请粘贴 OpenAPI / Swagger / Postman 或 URL 列表内容");
        return;
      }
      if (mode === "url" && !remoteUrl.trim()) {
        toast.error("请填写远程规范 URL");
        return;
      }

      const requestSnapshot: AssetImportInputSnapshot = {
        sourceMode: mode,
        file: mode === "file" ? toAssetImportFileIdentity(activeFile, activeFileSelectionId) : null,
        pasteText: mode === "paste" ? pasteText : "",
        remoteUrl: mode === "url" ? remoteUrl.trim() : "",
        baseUrl: baseUrl.trim(),
        companyId,
        format,
      };
      const requestFingerprint = computeAssetImportFingerprint(requestSnapshot);

      if (
        !dryRun &&
        !canCommitAssetImport(
          previewStateRef.current.preview,
          previewStateRef.current.previewFingerprint,
          requestFingerprint,
          false,
        )
      ) {
        return;
      }

      const { state: startedState, requestId } = beginAssetImportRequest(previewStateRef.current, dryRun);
      updatePreviewState(startedState);
      if (dryRun) {
        setParsing(true);
        setCommitting(false);
      } else {
        setCommitting(true);
        setParsing(false);
      }

      try {
        const res = await api.importAssets({
          file: mode === "file" ? activeFile : null,
          content: mode === "paste" ? pasteText : undefined,
          url: mode === "url" ? remoteUrl.trim() : undefined,
          format,
          baseUrl: baseUrl.trim(),
          companyId: selectedCompanyId,
          dryRun,
        });
        const { state: nextState, applied } = applyAssetImportSuccess(
          previewStateRef.current,
          requestId,
          res,
          requestFingerprint,
          requestSnapshot,
        );
        if (!applied) {
          return;
        }
        updatePreviewState(nextState);
        setVisibleLimit(PREVIEW_PAGE_SIZE);
        if (dryRun) {
          if (res.total_assets === 0 && res.error_count > 0) {
            toast.warning(`解析完成，发现 ${res.error_count} 条错误，请检查配置`);
          } else {
            toast.success(`解析完成：${res.services_total} 个服务，${res.endpoints_total} 个接口`);
          }
        } else {
          const summary = summarizeAssetImportCommit(res);
          if (summary.status === "failed") {
            toast.error(summary.toastText);
          } else if (summary.status === "partial") {
            toast.warning(summary.toastText);
          } else {
            toast.success(summary.toastText);
          }
        }
      } catch (e) {
        const { applied } = applyAssetImportFailure(previewStateRef.current, requestId);
        if (!applied) {
          return;
        }
        toast.error(`${dryRun ? "解析" : "入库"}失败：${(e as Error).message}`);
      } finally {
        if (requestId === previewStateRef.current.requestSeq) {
          setParsing(false);
          setCommitting(false);
        }
      }
    },
    [
      canWriteAssets,
      sourceMode,
      file,
      fileSelectionId,
      pasteText,
      remoteUrl,
      format,
      baseUrl,
      companyId,
      selectedCompanyId,
      updatePreviewState,
    ],
  );

  const handleSelectFile = (nextFile: File | null) => {
    if (!canWriteAssets || !nextFile) return;
    if (nextFile.size > MAX_FILE_BYTES) {
      toast.error("文件超过 10 MB 大小限制");
      return;
    }
    const nextSelectionId = ++fileSelectionSeqRef.current;
    setFile(nextFile);
    setFileSelectionId(nextSelectionId);
    setSourceMode("file");
    void runImport(true, { file: nextFile, fileSelectionId: nextSelectionId, mode: "file" });
  };

  const handleClearFile = () => {
    updatePreviewState(resetAssetImportPreview(previewStateRef.current));
    fileSelectionSeqRef.current += 1;
    setFile(null);
    setFileSelectionId(0);
    setParsing(false);
    setCommitting(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLElement>) => {
    e.preventDefault();
    setDragActive(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      handleSelectFile(dropped);
    }
  };

  const currentInput: AssetImportInputSnapshot = {
    sourceMode,
    file: toAssetImportFileIdentity(file, fileSelectionId),
    pasteText,
    remoteUrl,
    baseUrl,
    companyId,
    format,
  };
  const currentFingerprint = computeAssetImportFingerprint(currentInput);
  const busy = parsing || committing;
  const isPreviewStale = isAssetImportPreviewStale(preview, previewFingerprint, currentFingerprint);
  const canCommit = canCommitAssetImport(preview, previewFingerprint, currentFingerprint, busy);
  const isCommitted = Boolean(preview && !preview.dry_run);
  const hasInputChangedAfterCommit = isCommitted && previewFingerprint !== currentFingerprint;
  const changedFields = isPreviewStale ? getChangedImportFields(previewSnapshot, currentInput) : null;
  const visibleItems = preview ? preview.items.slice(0, visibleLimit) : [];
  const hasMoreItems = preview ? preview.items.length > visibleLimit : false;
  const commitSummary = preview && !preview.dry_run ? summarizeAssetImportCommit(preview) : null;
  const showCommittedButtonState = isCommitted && !hasInputChangedAfterCommit;

  let commitButtonLabel = "确认入库";
  if (showCommittedButtonState) {
    commitButtonLabel = commitSummary?.status === "failed" ? "入库失败" : "已入库";
  } else if (preview?.dry_run && !isPreviewStale) {
    commitButtonLabel = `确认入库 (${preview.total_assets})`;
  }

  return (
    <div className="max-w-5xl space-y-5">
      {isReadOnly ? (
        <PermissionNotice
          variant="banner"
          description={`当前角色为${formatRoleLabel(currentUser.role)}，资产规范导入为只读，上传文件、粘贴解析与确认入库仅限运维或管理员操作。`}
        />
      ) : null}

      {/* Card 1: Source Input & Options */}
      {canWriteAssets ? (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 pb-4">
            <CardTitle className="text-base">导入 API 规范或 URL 列表</CardTitle>
            <fieldset
              aria-label="导入方式"
              className={cn(
                "inline-flex items-center rounded-lg border border-border/80 bg-muted/70 p-0.5 text-xs transition-colors",
                changedFields?.sourceMode &&
                  "border-amber-400 ring-2 ring-amber-100 dark:border-amber-500/80 dark:ring-amber-950/60",
              )}
            >
              {(
                [
                  { key: "file", label: "上传文件" },
                  { key: "paste", label: "粘贴文本" },
                  { key: "url", label: "远程 URL" },
                ] as const
              ).map((m) => (
                <button
                  key={m.key}
                  type="button"
                  onClick={() => setSourceMode(m.key)}
                  className={cn(
                    "rounded-md px-2.5 py-1 transition-all",
                    sourceMode === m.key
                      ? "bg-background font-medium text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {m.label}
                </button>
              ))}
            </fieldset>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Source Mode: File Upload */}
            {sourceMode === "file" && (
              <div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".yaml,.yml,.json,.txt,.csv"
                  aria-label="选择要导入的资产文件"
                  className="hidden"
                  onChange={(e) => {
                    handleSelectFile(e.target.files?.[0] ?? null);
                    e.target.value = "";
                  }}
                />
                {file ? (
                  <section
                    aria-label="已选文件拖拽替换区域"
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragActive(true);
                    }}
                    onDragLeave={() => setDragActive(false)}
                    onDrop={handleDrop}
                    className={cn(
                      "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-dashed bg-muted/30 px-4 py-4 transition-colors",
                      dragActive ? "border-primary bg-primary/5" : "border-border",
                    )}
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-background text-muted-foreground shadow-2xs">
                        <FileTextIcon className="size-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">
                            {file.name} ({formatFileSize(file.size)})
                          </span>
                          {preview?.detected_label && (
                            <span className="inline-flex items-center rounded-md border border-emerald-200/80 bg-emerald-50 px-2 py-0.5 font-medium text-[11px] text-emerald-700 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300">
                              {format === "auto" ? `自动识别：${preview.detected_label}` : preview.detected_label}
                            </span>
                          )}
                        </div>
                        <p className="mt-0.5 text-muted-foreground text-xs">
                          支持拖拽替换 OpenAPI / Swagger / Postman / URL 列表文件
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        disabled={busy}
                      >
                        替换文件
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        type="button"
                        aria-label="清除文件"
                        onClick={handleClearFile}
                        disabled={busy}
                      >
                        <XIcon className="size-3.5" /> 清除
                      </Button>
                    </div>
                  </section>
                ) : (
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragActive(true);
                    }}
                    onDragLeave={() => setDragActive(false)}
                    onDrop={handleDrop}
                    className={cn(
                      "flex w-full cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-7 text-center transition-colors",
                      dragActive
                        ? "border-primary bg-primary/5"
                        : "border-border bg-muted/25 hover:border-foreground/30 hover:bg-muted/40",
                    )}
                  >
                    <div className="mb-2.5 flex size-10 items-center justify-center rounded-lg border bg-background text-muted-foreground shadow-2xs">
                      <UploadIcon className="size-4" />
                    </div>
                    <p className="font-medium text-sm">点击选择或拖拽文件到此处</p>
                    <p className="mt-1 text-muted-foreground text-xs">
                      支持 OpenAPI 3.0/3.1 (YAML/JSON)、Swagger 2.0、Postman v2.1、URL 列表 / CSV（最大 10 MB）
                    </p>
                  </button>
                )}
              </div>
            )}

            {/* Source Mode: Paste Text */}
            {sourceMode === "paste" && (
              <div className="space-y-1.5">
                <Label htmlFor="import-paste-content">规范或 URL 列表内容</Label>
                <Textarea
                  id="import-paste-content"
                  rows={7}
                  className={cn("font-mono text-xs", changedFields?.pasteText && STALE_FIELD_CLASS)}
                  placeholder={`粘贴 OpenAPI YAML/JSON、Swagger 2.0、Postman Collection JSON，或每行一个 URL：\nhttps://api.acme.com/v1/orders\nPOST https://api.acme.com/v1/orders`}
                  value={pasteText}
                  onChange={(e) => setPasteText(e.target.value)}
                />
              </div>
            )}

            {/* Source Mode: Remote URL */}
            {sourceMode === "url" && (
              <div className="space-y-1.5">
                <Label htmlFor="import-remote-url">远程规范 URL</Label>
                <Input
                  id="import-remote-url"
                  className={cn("font-mono text-sm", changedFields?.remoteUrl && STALE_FIELD_CLASS)}
                  placeholder="https://api.example.com/openapi.json"
                  value={remoteUrl}
                  onChange={(e) => setRemoteUrl(e.target.value)}
                />
                <p className="text-muted-foreground text-xs">
                  服务端将在 15 秒超时限制下拉取该规范，默认拦截回环地址、内网地址及云元数据 IP（SSRF 防护）。
                </p>
              </div>
            )}

            {/* Options Row */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="space-y-1.5">
                <Label htmlFor="base-url-override">基础 URL 覆盖（可选）</Label>
                <Input
                  id="base-url-override"
                  className={cn("font-mono text-sm", changedFields?.baseUrl && STALE_FIELD_CLASS)}
                  placeholder="https://api.acme.com"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="related-company">关联企业（可选）</Label>
                <Select value={companyId} onValueChange={setCompanyId}>
                  <SelectTrigger
                    id="related-company"
                    className={cn("w-full", changedFields?.companyId && STALE_FIELD_CLASS)}
                  >
                    <SelectValue placeholder="不关联企业" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">不关联企业</SelectItem>
                    {companies.map((c) => (
                      <SelectItem key={c.id} value={String(c.id)}>
                        {c.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="import-format-select">格式识别</Label>
                <Select value={format} onValueChange={(v) => setFormat(v as AssetImportFormat)}>
                  <SelectTrigger
                    id="import-format-select"
                    className={cn("w-full", changedFields?.format && STALE_FIELD_CLASS)}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {FORMAT_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            {/* Right-Aligned Action Buttons */}
            <div className="flex items-center justify-end gap-2.5 pt-1">
              <Button
                variant={isPreviewStale || hasInputChangedAfterCommit ? "default" : "outline"}
                type="button"
                onClick={() => void runImport(true)}
                disabled={busy || !hasSourceInput}
              >
                {parsing && <Loader2Icon className="size-4 animate-spin" />}
                {preview ? "重新解析" : "解析预览"}
              </Button>
              <Button
                variant={isPreviewStale || isCommitted ? "outline" : "default"}
                type="button"
                onClick={() => void runImport(false)}
                disabled={!canCommit}
              >
                {committing && <Loader2Icon className="size-4 animate-spin" />}
                {!committing && showCommittedButtonState && commitSummary?.status !== "failed" && (
                  <CheckCircle2Icon className="size-4" />
                )}
                {commitButtonLabel}
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* Card 2: Parse Preview */}
      {preview && (
        <Card className="overflow-hidden">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 border-b pb-4">
            <div className="flex items-center gap-2">
              <CardTitle className="text-base">解析预览</CardTitle>
              {preview.detected_label && (
                <Badge variant="outline" className="font-normal text-xs">
                  {preview.detected_label}
                </Badge>
              )}
              {isPreviewStale && (
                <Badge
                  variant="outline"
                  className="border-amber-300 bg-amber-50 font-medium text-amber-700 text-xs dark:border-amber-700/80 dark:bg-amber-950/50 dark:text-amber-300"
                >
                  预览已过期
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="rounded-md border bg-muted/60 px-2 py-0.5 font-medium text-foreground">
                服务 {preview.services_total}
              </span>
              <span className="rounded-md border bg-muted/60 px-2 py-0.5 font-medium text-foreground">
                接口 {preview.endpoints_total}
              </span>
              <span className="rounded-md border border-emerald-200/80 bg-emerald-50 px-2 py-0.5 font-medium text-emerald-700 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300">
                新增 {preview.new_count}
              </span>
              <span className="rounded-md border border-blue-200/80 bg-blue-50 px-2 py-0.5 font-medium text-blue-700 dark:border-blue-800/70 dark:bg-blue-950/50 dark:text-blue-300">
                已存在合并 {preview.existing_count}
              </span>
              <span
                className={cn(
                  "rounded-md border px-2 py-0.5 font-medium",
                  preview.error_count > 0
                    ? "border-rose-200/80 bg-rose-50 text-rose-700 dark:border-rose-800/70 dark:bg-rose-950/50 dark:text-rose-300"
                    : "bg-muted/60 text-muted-foreground",
                )}
              >
                错误 {preview.error_count}
              </span>
            </div>
          </CardHeader>

          <CardContent className="p-0">
            {isPreviewStale && (
              <div
                role="alert"
                className="mx-5 mt-4 mb-2 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-amber-800 text-xs dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200"
              >
                <div className="flex items-center gap-2">
                  <AlertTriangleIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  <span>导入配置已变更，当前预览与输入不一致，请重新解析后再确认入库。</span>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  type="button"
                  onClick={() => void runImport(true)}
                  disabled={busy || !hasSourceInput}
                  className="h-7 shrink-0 border-amber-300 bg-background text-amber-800 hover:bg-amber-100/60 hover:text-amber-900 dark:border-amber-700/80 dark:text-amber-200 dark:hover:bg-amber-900/40"
                >
                  {parsing && <Loader2Icon className="size-3.5 animate-spin" />}
                  重新解析
                </Button>
              </div>
            )}

            {commitSummary && (
              <div
                className={cn(
                  "flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3 text-sm",
                  commitSummary.status === "success" &&
                    "bg-emerald-50/70 text-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-200",
                  commitSummary.status === "partial" &&
                    "bg-amber-50/70 text-amber-800 dark:bg-amber-950/30 dark:text-amber-200",
                  commitSummary.status === "failed" &&
                    "bg-rose-50/70 text-rose-800 dark:bg-rose-950/30 dark:text-rose-200",
                )}
              >
                <div className="flex items-center gap-2">
                  {commitSummary.status === "success" ? (
                    <CheckCircle2Icon className="size-4 shrink-0" />
                  ) : (
                    <AlertCircleIcon className="size-4 shrink-0" />
                  )}
                  <span>{commitSummary.bannerText}</span>
                </div>
                {commitSummary.showAssetsLink && (
                  <Button variant="outline" size="sm" asChild>
                    <Link href="/function/assets">前往资产页查看</Link>
                  </Button>
                )}
              </div>
            )}

            {preview.truncated && (
              <div className="flex items-center gap-2 border-b bg-amber-50/70 px-5 py-2.5 text-amber-800 text-xs dark:bg-amber-950/30 dark:text-amber-200">
                <AlertCircleIcon className="size-4 shrink-0" />
                <span>
                  共解析出 {preview.total_before_cap} 条资产，已按单次导入上限截断为前 {preview.total_assets} 条。
                </span>
              </div>
            )}

            {preview.errors.length > 0 && (
              <div className="border-b bg-rose-50/60 px-5 py-3 text-xs dark:bg-rose-950/20">
                <div className="mb-1.5 flex items-center gap-1.5 font-medium text-rose-700 dark:text-rose-300">
                  <AlertCircleIcon className="size-3.5" />
                  {preview.dry_run
                    ? `解析错误（${preview.errors.length} 条，有效条目仍可继续导入）`
                    : `错误详情（${preview.errors.length} 条）`}
                </div>
                <ul className="max-h-36 space-y-1 overflow-y-auto text-rose-700/90 dark:text-rose-300/90">
                  {preview.errors.slice(0, 30).map((err) => (
                    <li key={`${err.location}-${err.line ?? 0}-${err.message}`} className="font-mono">
                      [{err.location}] {err.message}
                    </li>
                  ))}
                  {preview.errors.length > 30 && <li>…其余 {preview.errors.length - 30} 条错误已省略</li>}
                </ul>
              </div>
            )}

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/40">
                    <TableHead className="w-20 pl-5">类型</TableHead>
                    <TableHead className="w-24">方法</TableHead>
                    <TableHead>目标 URL / 路径</TableHead>
                    <TableHead className="w-28">参数</TableHead>
                    <TableHead className="w-32 pr-5 text-right">去重状态</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody className={cn(isPreviewStale && "opacity-55 transition-opacity")}>
                  {visibleItems.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        未解析出可导入的服务或接口
                      </TableCell>
                    </TableRow>
                  ) : (
                    visibleItems.map((item) => {
                      const paramTooltip =
                        item.params && item.params.length > 0
                          ? item.params.map((p) => `${p.location}:${p.name}${p.type ? ` (${p.type})` : ""}`).join(", ")
                          : undefined;
                      return (
                        <TableRow key={`${item.type}-${item.method ?? ""}-${item.url}`}>
                          <TableCell className="pl-5 font-medium text-muted-foreground">
                            {item.type === "service" ? "服务" : "接口"}
                          </TableCell>
                          <TableCell>
                            {item.method ? (
                              <span
                                className={cn(
                                  "inline-flex items-center rounded border px-2 py-0.5 font-semibold text-[11px]",
                                  METHOD_BADGE_STYLES[item.method] ?? "border-border bg-muted text-foreground",
                                )}
                              >
                                {item.method}
                              </span>
                            ) : (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs">{item.url}</TableCell>
                          <TableCell className="text-muted-foreground text-xs" title={paramTooltip}>
                            {item.type === "service" ? "—" : `${item.param_count} 个参数`}
                          </TableCell>
                          <TableCell className="pr-5 text-right">
                            {item.status === "existing" ? (
                              <span className="inline-flex items-center rounded-md border border-blue-200/70 bg-blue-50 px-2 py-0.5 font-medium text-[11px] text-blue-700 dark:border-blue-800/70 dark:bg-blue-950/50 dark:text-blue-300">
                                已存在合并
                              </span>
                            ) : (
                              <span className="inline-flex items-center rounded-md border border-emerald-200/70 bg-emerald-50 px-2 py-0.5 font-medium text-[11px] text-emerald-700 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300">
                                新增
                              </span>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })
                  )}
                </TableBody>
              </Table>
            </div>

            {hasMoreItems && (
              <div className="flex items-center justify-center border-t py-3">
                <Button
                  variant="ghost"
                  size="sm"
                  type="button"
                  onClick={() => setVisibleLimit((n) => n + PREVIEW_PAGE_SIZE)}
                >
                  显示更多（当前 {visibleItems.length} / {preview.items.length}）
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
