"use client";

import { useId } from "react";

import { PaletteIcon, RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type FontKey, fontOptions } from "@/lib/fonts/registry";
import type { ContentLayout, NavbarStyle, SidebarCollapsible, SidebarVariant } from "@/lib/preferences/layout";
import {
  applyContentLayout,
  applyFont,
  applyNavbarStyle,
  applySidebarCollapsible,
  applySidebarVariant,
} from "@/lib/preferences/layout-utils";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { THEME_PRESET_OPTIONS, type ThemeMode, type ThemePreset } from "@/lib/preferences/theme";
import { applyThemePreset } from "@/lib/preferences/theme-utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

const THEME_PRESET_LABELS: Record<ThemePreset, string> = {
  default: "默认",
  brutalist: "Brutalist",
  "soft-pop": "Soft Pop",
  tangerine: "Tangerine",
};

export function AppearanceCard({ className }: { className?: string } = {}) {
  const baseId = useId();
  const themePresetId = `${baseId}-theme-preset`;
  const fontId = `${baseId}-font`;
  const themeModeLabelId = `${baseId}-theme-mode-label`;
  const pageLayoutLabelId = `${baseId}-page-layout-label`;
  const navbarStyleLabelId = `${baseId}-navbar-style-label`;
  const sidebarStyleLabelId = `${baseId}-sidebar-style-label`;
  const sidebarCollapsibleLabelId = `${baseId}-sidebar-collapsible-label`;

  const themeMode = usePreferencesStore((s) => s.themeMode);
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);
  const contentLayout = usePreferencesStore((s) => s.contentLayout);
  const setContentLayout = usePreferencesStore((s) => s.setContentLayout);
  const navbarStyle = usePreferencesStore((s) => s.navbarStyle);
  const setNavbarStyle = usePreferencesStore((s) => s.setNavbarStyle);
  const variant = usePreferencesStore((s) => s.sidebarVariant);
  const setSidebarVariant = usePreferencesStore((s) => s.setSidebarVariant);
  const collapsible = usePreferencesStore((s) => s.sidebarCollapsible);
  const setSidebarCollapsible = usePreferencesStore((s) => s.setSidebarCollapsible);
  const font = usePreferencesStore((s) => s.font);
  const setFont = usePreferencesStore((s) => s.setFont);

  const onThemePresetChange = (preset: ThemePreset) => {
    applyThemePreset(preset);
    setThemePreset(preset);
    void persistPreference("theme_preset", preset);
  };

  const onThemeModeChange = (mode: ThemeMode | "") => {
    if (!mode) return;
    setThemeMode(mode);
    void persistPreference("theme_mode", mode);
  };

  const onContentLayoutChange = (layout: ContentLayout | "") => {
    if (!layout) return;
    applyContentLayout(layout);
    setContentLayout(layout);
    void persistPreference("content_layout", layout);
  };

  const onNavbarStyleChange = (style: NavbarStyle | "") => {
    if (!style) return;
    applyNavbarStyle(style);
    setNavbarStyle(style);
    void persistPreference("navbar_style", style);
  };

  const onSidebarStyleChange = (value: SidebarVariant | "") => {
    if (!value) return;
    setSidebarVariant(value);
    applySidebarVariant(value);
    void persistPreference("sidebar_variant", value);
  };

  const onSidebarCollapseModeChange = (value: SidebarCollapsible | "") => {
    if (!value) return;
    setSidebarCollapsible(value);
    applySidebarCollapsible(value);
    void persistPreference("sidebar_collapsible", value);
  };

  const onFontChange = (value: FontKey | "") => {
    if (!value) return;
    applyFont(value);
    setFont(value);
    void persistPreference("font", value);
  };

  const handleRestore = () => {
    onThemePresetChange(PREFERENCE_DEFAULTS.theme_preset);
    onThemeModeChange(PREFERENCE_DEFAULTS.theme_mode);
    onContentLayoutChange(PREFERENCE_DEFAULTS.content_layout);
    onNavbarStyleChange(PREFERENCE_DEFAULTS.navbar_style);
    onSidebarStyleChange(PREFERENCE_DEFAULTS.sidebar_variant);
    onSidebarCollapseModeChange(PREFERENCE_DEFAULTS.sidebar_collapsible);
    onFontChange(PREFERENCE_DEFAULTS.font);
    toast.success("已恢复默认界面与布局偏好");
  };

  return (
    <Card className={className ?? "mb-4 break-inside-avoid md:mb-6"}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <PaletteIcon className="size-4" aria-hidden="true" />
          界面与布局偏好
        </CardTitle>
        <CardDescription>
          自定义主题预设、界面字体、页面宽度与侧边栏外观，修改后立即生效、无需保存。
          <br />
          该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后将恢复默认。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 **:data-[slot=toggle-group]:w-full **:data-[slot=toggle-group-item]:flex-1 **:data-[slot=toggle-group-item]:text-xs">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor={themePresetId} className="font-normal text-muted-foreground text-sm">
              主题预设
            </Label>
            <Select value={themePreset} onValueChange={onThemePresetChange}>
              <SelectTrigger id={themePresetId} className="w-full">
                <SelectValue placeholder="选择预设" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {THEME_PRESET_OPTIONS.map((preset) => (
                    <SelectItem key={preset.value} value={preset.value}>
                      <span
                        className="size-2.5 shrink-0 rounded-full"
                        style={{
                          backgroundColor:
                            (resolvedThemeMode ?? "light") === "dark" ? preset.primary.dark : preset.primary.light,
                        }}
                      />
                      {THEME_PRESET_LABELS[preset.value] ?? preset.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor={fontId} className="font-normal text-muted-foreground text-sm">
              界面字体
            </Label>
            <Select value={font} onValueChange={onFontChange}>
              <SelectTrigger id={fontId} className="w-full">
                <SelectValue placeholder="选择字体" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {fontOptions.map((option) => (
                    <SelectItem key={option.key} value={option.key}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="space-y-1.5">
          <Label id={themeModeLabelId} className="font-normal text-muted-foreground text-sm">
            明暗模式
          </Label>
          <ToggleGroup
            aria-labelledby={themeModeLabelId}
            size="sm"
            spacing={0}
            variant="outline"
            type="single"
            value={themeMode}
            onValueChange={onThemeModeChange}
          >
            <ToggleGroupItem value="light" aria-label="浅色模式">
              浅色
            </ToggleGroupItem>
            <ToggleGroupItem value="dark" aria-label="深色模式">
              深色
            </ToggleGroupItem>
            <ToggleGroupItem value="system" aria-label="跟随系统">
              跟随系统
            </ToggleGroupItem>
          </ToggleGroup>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label id={pageLayoutLabelId} className="font-normal text-muted-foreground text-sm">
              页面宽度
            </Label>
            <ToggleGroup
              aria-labelledby={pageLayoutLabelId}
              size="sm"
              spacing={0}
              variant="outline"
              type="single"
              value={contentLayout}
              onValueChange={onContentLayoutChange}
            >
              <ToggleGroupItem value="centered" aria-label="居中布局">
                居中
              </ToggleGroupItem>
              <ToggleGroupItem value="full-width" aria-label="全宽布局">
                全宽
              </ToggleGroupItem>
            </ToggleGroup>
          </div>

          <div className="space-y-1.5">
            <Label id={navbarStyleLabelId} className="font-normal text-muted-foreground text-sm">
              顶栏行为
            </Label>
            <ToggleGroup
              aria-labelledby={navbarStyleLabelId}
              size="sm"
              spacing={0}
              variant="outline"
              type="single"
              value={navbarStyle}
              onValueChange={onNavbarStyleChange}
            >
              <ToggleGroupItem value="sticky" aria-label="固定吸顶">
                固定吸顶
              </ToggleGroupItem>
              <ToggleGroupItem value="scroll" aria-label="随页滚动">
                随页滚动
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label id={sidebarStyleLabelId} className="font-normal text-muted-foreground text-sm">
              侧边栏样式
            </Label>
            <ToggleGroup
              aria-labelledby={sidebarStyleLabelId}
              size="sm"
              spacing={0}
              variant="outline"
              type="single"
              value={variant}
              onValueChange={onSidebarStyleChange}
            >
              <ToggleGroupItem value="inset" aria-label="内嵌侧边栏">
                内嵌
              </ToggleGroupItem>
              <ToggleGroupItem value="sidebar" aria-label="标准侧边栏">
                标准
              </ToggleGroupItem>
              <ToggleGroupItem value="floating" aria-label="悬浮侧边栏">
                悬浮
              </ToggleGroupItem>
            </ToggleGroup>
          </div>

          <div className="space-y-1.5">
            <Label id={sidebarCollapsibleLabelId} className="font-normal text-muted-foreground text-sm">
              侧边栏折叠方式
            </Label>
            <ToggleGroup
              aria-labelledby={sidebarCollapsibleLabelId}
              size="sm"
              spacing={0}
              variant="outline"
              type="single"
              value={collapsible}
              onValueChange={onSidebarCollapseModeChange}
            >
              <ToggleGroupItem value="icon" aria-label="仅图标折叠">
                仅图标
              </ToggleGroupItem>
              <ToggleGroupItem value="offcanvas" aria-label="抽屉隐藏">
                抽屉隐藏
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
        </div>

        <div className="flex justify-end border-t pt-4">
          <Button type="button" size="sm" variant="outline" onClick={handleRestore}>
            <RotateCcwIcon className="size-4" aria-hidden="true" />
            恢复默认外观
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
