"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronRight } from "lucide-react";

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { useVisibilityPoll, type VisibilityPollContext } from "@/hooks/use-visibility-poll";
import { api } from "@/lib/api";
import { getActiveSubItemUrl, isNestedPathMatch, normalizePathname } from "@/lib/navigation-utils";
import { cn } from "@/lib/utils";
import type {
  NavBadge,
  NavGroup,
  NavMainItem,
  NavMainLinkItem,
  NavMainParentItem,
} from "@/navigation/sidebar/sidebar-items";

interface NavMainProps {
  readonly items: readonly NavGroup[];
}
interface NavItemProps {
  readonly item: NavMainItem;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isSubItemActive: (item: NavMainParentItem, url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
  readonly interceptPendingCount: number;
  readonly llmConfigured: boolean;
}

interface NavLinkItemProps {
  readonly item: NavMainLinkItem;
  readonly isActive: boolean;
  readonly showIconFallback: boolean;
  readonly interceptPendingCount: number;
}

interface NavLinkIconProps {
  readonly item: NavMainLinkItem;
  readonly showFallback: boolean;
}

interface NavDropdownItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly interceptPendingCount: number;
  readonly llmConfigured: boolean;
}

interface NavCollapsibleItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly defaultOpen: boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly interceptPendingCount: number;
  readonly llmConfigured: boolean;
}

function CollapsedIconFallback({ title }: { title: string }) {
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-xs font-medium text-[10px] outline">
      {title.slice(0, 1)}
    </span>
  );
}

function hasSubItems(item: NavMainItem): item is NavMainParentItem {
  return Boolean(item.subItems?.length);
}

function useInterceptPendingCount() {
  const [count, setCount] = React.useState(0);
  const poll = React.useCallback(async (ctx: VisibilityPollContext) => {
    try {
      const list = await api.interceptPending();
      if (ctx.isCurrent()) setCount(list.length);
    } catch {
      /* ignore */
    }
  }, []);

  useVisibilityPoll(poll, { intervalMs: 5000, enabled: true, immediate: true });
  return count;
}

function useLLMConfigured() {
  const [configured, setConfigured] = React.useState(true);
  const poll = React.useCallback(async (ctx: VisibilityPollContext) => {
    try {
      const stats = await api.stats();
      if (ctx.isCurrent()) setConfigured(stats.llm_configured);
    } catch {
      /* ignore */
    }
  }, []);

  useVisibilityPoll(poll, { intervalMs: 15000, enabled: true, immediate: true });
  return configured;
}

export function NavMain({ items }: NavMainProps) {
  const rawPath = usePathname();
  const path = normalizePathname(rawPath);
  const interceptPendingCount = useInterceptPendingCount();
  const llmConfigured = useLLMConfigured();

  const isItemActive = (item: NavMainItem) => {
    if (hasSubItems(item)) {
      return item.subItems.some((sub) => isNestedPathMatch(path, sub.url));
    }

    return isNestedPathMatch(path, item.url);
  };

  const isSubItemActive = (item: NavMainParentItem, url: string) => {
    const activeUrl = getActiveSubItemUrl(
      path,
      item.subItems.map((sub) => sub.url),
    );
    return activeUrl === url;
  };

  const isSubmenuOpen = (item: NavMainParentItem) => {
    return item.subItems.some((sub) => isNestedPathMatch(path, sub.url));
  };

  return (
    <>
      {items.map((group) => (
        <SidebarGroup key={group.id}>
          {group.label && (
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              {group.label}
            </SidebarGroupLabel>
          )}
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map((item) => (
                <NavItem
                  key={item.id}
                  item={item}
                  isItemActive={isItemActive}
                  isSubItemActive={isSubItemActive}
                  isSubmenuOpen={isSubmenuOpen}
                  interceptPendingCount={interceptPendingCount}
                  llmConfigured={llmConfigured}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      ))}
    </>
  );
}

function NavItem({
  item,
  isItemActive,
  isSubItemActive,
  isSubmenuOpen,
  interceptPendingCount,
  llmConfigured,
}: NavItemProps) {
  const { state, isMobile } = useSidebar();
  const isCollapsedDesktop = state === "collapsed" && !isMobile;

  if (!hasSubItems(item)) {
    return (
      <NavLinkItem
        item={item}
        isActive={isItemActive(item)}
        showIconFallback={isCollapsedDesktop}
        interceptPendingCount={interceptPendingCount}
      />
    );
  }

  if (isCollapsedDesktop) {
    return (
      <NavDropdownItem
        item={item}
        isActive={isItemActive(item)}
        isSubItemActive={(url) => isSubItemActive(item, url)}
        interceptPendingCount={interceptPendingCount}
        llmConfigured={llmConfigured}
      />
    );
  }

  return (
    <NavCollapsibleItem
      item={item}
      isActive={isItemActive(item)}
      defaultOpen={isSubmenuOpen(item)}
      isSubItemActive={(url) => isSubItemActive(item, url)}
      interceptPendingCount={interceptPendingCount}
      llmConfigured={llmConfigured}
    />
  );
}

// LLMUnconfiguredBadge highlights the LLM navigation entry when no provider is active.
function LLMUnconfiguredBadge({
  configured,
  variant = "inline",
}: {
  configured: boolean;
  variant?: "inline" | "icon";
}) {
  if (configured) return null;

  if (variant === "icon") {
    return (
      <span
        aria-hidden="true"
        className="pointer-events-none absolute -top-0.5 -right-0.5 size-2 rounded-full bg-amber-500 shadow-sm ring-1 ring-background"
      />
    );
  }

  return (
    <span className="ml-auto inline-flex shrink-0 items-center rounded-full bg-amber-500/15 px-1.5 py-0.5 font-medium text-[10px] text-amber-700 leading-none dark:text-amber-400">
      未配置
    </span>
  );
}

// InterceptPendingBadge renders a count badge when there are unresolved approval requests.
function InterceptPendingBadge({ count, variant = "menu" }: { count: number; variant?: "menu" | "inline" | "icon" }) {
  if (count === 0) return null;
  const label = count > 99 ? "99+" : String(count);

  if (variant === "icon") {
    return (
      <span className="pointer-events-none absolute -top-0.5 -right-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[9px] text-white leading-none shadow-sm ring-1 ring-background">
        {label}
      </span>
    );
  }

  if (variant === "inline") {
    return (
      <span className="ml-auto inline-flex h-4.5 min-w-[18px] shrink-0 items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[10px] text-white leading-none shadow-sm ring-1 ring-amber-400/40">
        {label}
      </span>
    );
  }

  return (
    <SidebarMenuBadge className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[10px] text-white leading-none shadow-sm ring-1 ring-amber-400/40">
      {label}
    </SidebarMenuBadge>
  );
}

function NavLinkItem({ item, isActive, showIconFallback, interceptPendingCount }: NavLinkItemProps) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton asChild aria-disabled={item.disabled} tooltip={item.title} isActive={isActive}>
        <Link
          prefetch={false}
          href={item.url}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
        >
          <NavLinkIcon item={item} showFallback={showIconFallback} />
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {item.id === "approvals" ? (
        <InterceptPendingBadge count={interceptPendingCount} />
      ) : (
        <NavItemBadge badge={item.badge} />
      )}
    </SidebarMenuItem>
  );
}

function NavLinkIcon({ item, showFallback }: NavLinkIconProps) {
  const Icon = item.icon;

  if (Icon) {
    return <Icon />;
  }

  if (showFallback) {
    return <CollapsedIconFallback title={item.title} />;
  }

  return null;
}

function NavDropdownItem({
  item,
  isActive,
  isSubItemActive,
  interceptPendingCount,
  llmConfigured,
}: NavDropdownItemProps) {
  const Icon = item.icon;
  const hasApprovals = item.subItems.some((sub) => sub.id === "approvals");
  const hasLLM = item.subItems.some((sub) => sub.id === "llm");

  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon ? <Icon /> : <CollapsedIconFallback title={item.title} />}
            <span>{item.title}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>

        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-48">
          <DropdownMenuGroup>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <DropdownMenuItem key={subItem.id} asChild disabled={subItem.disabled}>
                  <Link
                    prefetch={false}
                    href={subItem.url}
                    target={subItem.newTab ? "_blank" : undefined}
                    rel={subItem.newTab ? "noreferrer" : undefined}
                    aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                    className="flex items-center gap-2"
                  >
                    {SubIcon && <SubIcon />}
                    <span className="truncate">{subItem.title}</span>
                    {subItem.id === "approvals" && (
                      <InterceptPendingBadge count={interceptPendingCount} variant="inline" />
                    )}
                    {subItem.id === "llm" && <LLMUnconfiguredBadge configured={llmConfigured} variant="inline" />}
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      {hasApprovals && <InterceptPendingBadge count={interceptPendingCount} variant="icon" />}
      {hasLLM && <LLMUnconfiguredBadge configured={llmConfigured} variant="icon" />}
    </SidebarMenuItem>
  );
}

function NavCollapsibleItem({
  item,
  isActive,
  defaultOpen,
  isSubItemActive,
  interceptPendingCount,
  llmConfigured,
}: NavCollapsibleItemProps) {
  const Icon = item.icon;
  const [open, setOpen] = React.useState(defaultOpen);
  const hasApprovals = item.subItems.some((sub) => sub.id === "approvals");
  const hasLLM = item.subItems.some((sub) => sub.id === "llm");
  const showCollapsedApprovalsBadge = hasApprovals && !open && interceptPendingCount > 0;
  const showCollapsedLLMBadge = hasLLM && !open && !llmConfigured;
  const showCollapsedParentBadge = showCollapsedApprovalsBadge || showCollapsedLLMBadge;

  React.useEffect(() => {
    if (isActive) {
      setOpen(true);
    }
  }, [isActive]);

  return (
    <Collapsible asChild open={open} onOpenChange={setOpen} className="group/collapsible">
      <SidebarMenuItem>
        <CollapsibleTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon && <Icon />}
            <span>{item.title}</span>
            {showCollapsedApprovalsBadge && <InterceptPendingBadge count={interceptPendingCount} variant="inline" />}
            {showCollapsedLLMBadge && <LLMUnconfiguredBadge configured={llmConfigured} variant="inline" />}
            <ChevronRight
              className={cn(
                "transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90",
                !showCollapsedParentBadge && "ml-auto",
              )}
            />
          </SidebarMenuButton>
        </CollapsibleTrigger>
        <NavItemBadge badge={item.badge} />

        <CollapsibleContent>
          <SidebarMenuSub>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <SidebarMenuSubItem key={subItem.id}>
                  <SidebarMenuSubButton
                    asChild
                    aria-disabled={subItem.disabled}
                    isActive={isSubItemActive(subItem.url)}
                  >
                    <Link
                      prefetch={false}
                      href={subItem.url}
                      target={subItem.newTab ? "_blank" : undefined}
                      rel={subItem.newTab ? "noreferrer" : undefined}
                    >
                      {SubIcon && <SubIcon />}
                      <span className="truncate">{subItem.title}</span>
                      {subItem.id === "approvals" && (
                        <InterceptPendingBadge count={interceptPendingCount} variant="inline" />
                      )}
                      {subItem.id === "llm" && <LLMUnconfiguredBadge configured={llmConfigured} variant="inline" />}
                    </Link>
                  </SidebarMenuSubButton>
                </SidebarMenuSubItem>
              );
            })}
          </SidebarMenuSub>
        </CollapsibleContent>
      </SidebarMenuItem>
    </Collapsible>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-sm border capitalize",
        badge === "new" &&
          "border-status-success-border text-status-success-foreground peer-hover/menu-button:text-status-success-foreground peer-data-active/menu-button:text-status-success-foreground",
        badge === "soon" && "border-muted-foreground text-muted-foreground",
      )}
    >
      {badge}
    </SidebarMenuBadge>
  );
}
