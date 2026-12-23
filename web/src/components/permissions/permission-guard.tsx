"use client";

import type * as React from "react";

import { LockIcon, ShieldAlertIcon } from "lucide-react";

import { Card, CardContent } from "@/components/ui/card";
import { useCurrentUser } from "@/hooks/use-current-user";
import type { Capability } from "@/lib/auth";
import { cn } from "@/lib/utils";

export interface RequirePermissionProps {
  capability?: Capability | string;
  capabilities?: readonly (Capability | string)[];
  mode?: "all" | "any";
  fallback?: React.ReactNode;
  loadingFallback?: React.ReactNode;
  children: React.ReactNode;
}

export function RequirePermission({
  capability,
  capabilities,
  mode = "all",
  fallback = null,
  loadingFallback = null,
  children,
}: RequirePermissionProps) {
  const { can, loading } = useCurrentUser();

  if (loading) {
    return <>{loadingFallback}</>;
  }

  const required = capabilities ?? (capability ? [capability] : []);
  const allowed =
    required.length === 0
      ? false
      : mode === "any"
        ? required.some((cap) => can(cap))
        : required.every((cap) => can(cap));

  return <>{allowed ? children : fallback}</>;
}

export interface PermissionNoticeProps {
  variant?: "banner" | "empty";
  title?: string;
  description: string;
  className?: string;
}

export function PermissionNotice({ variant = "banner", title, description, className }: PermissionNoticeProps) {
  if (variant === "empty") {
    return (
      <Card className={cn("border-dashed", className)}>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <div className="flex size-11 items-center justify-center rounded-full border bg-muted/60 text-muted-foreground">
            <ShieldAlertIcon className="size-5" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            {title ? <p className="font-medium text-foreground text-sm">{title}</p> : null}
            <p className="max-w-md text-muted-foreground text-xs leading-relaxed">{description}</p>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div
      role="status"
      className={cn(
        "flex w-full items-center gap-3 rounded-xl border border-border bg-muted/40 px-4 py-3 text-sm",
        className,
      )}
    >
      <LockIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
      <div className="min-w-0">
        {title ? <p className="font-medium text-foreground text-xs">{title}</p> : null}
        <p className="text-muted-foreground text-xs leading-relaxed">{description}</p>
      </div>
    </div>
  );
}
