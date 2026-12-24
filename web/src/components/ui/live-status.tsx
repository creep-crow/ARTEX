"use client";

import type * as React from "react";

import { cn } from "@/lib/utils";

type LiveStatusElement = "div" | "p" | "span";

export interface LiveStatusProps extends Omit<React.HTMLAttributes<HTMLElement>, "role"> {
  tone?: "polite" | "assertive";
  as?: LiveStatusElement;
  children?: React.ReactNode;
}

function hasLiveStatusContent(children: React.ReactNode): boolean {
  if (children === null || children === undefined || typeof children === "boolean") {
    return false;
  }
  if (typeof children === "string") {
    return children.trim().length > 0;
  }
  if (Array.isArray(children)) {
    return children.some(hasLiveStatusContent);
  }
  return true;
}

// LiveStatus keeps its live-region container mounted in the DOM even when empty
// so screen readers (including VoiceOver/Safari and JAWS/NVDA) reliably observe
// subsequent text mutations without causing layout shift or flex-gap artifacts.
function LiveStatus({
  tone = "polite",
  as: Component = "div",
  className,
  children,
  "aria-atomic": ariaAtomic,
  ...props
}: LiveStatusProps) {
  const isEmpty = !hasLiveStatusContent(children);
  const role = tone === "assertive" ? "alert" : "status";

  return (
    <Component
      role={role}
      aria-live={tone}
      aria-atomic={ariaAtomic ?? true}
      data-slot="live-status"
      data-tone={tone}
      data-empty={isEmpty ? "true" : undefined}
      className={isEmpty ? "sr-only" : cn(className)}
      {...props}
    >
      {isEmpty ? null : children}
    </Component>
  );
}

export { LiveStatus };
