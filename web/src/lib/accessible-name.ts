import type * as React from "react";

interface AccessibleNameProps {
  "aria-label"?: string;
  "aria-labelledby"?: string;
  id?: string;
  title?: string;
}

function hasNonEmptyString(value: unknown): boolean {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Returns true if the control exposes a programmatic accessible name via
 * `aria-label`, `aria-labelledby`, an `id` for `<Label htmlFor>`, or
 * (when `allowTitle` is enabled, e.g. for icon buttons) a `title` attribute.
 */
export function hasAccessibleNameProps(
  props: AccessibleNameProps,
  options?: { readonly allowTitle?: boolean },
): boolean {
  if (hasNonEmptyString(props["aria-label"]) || hasNonEmptyString(props["aria-labelledby"])) {
    return true;
  }
  if (hasNonEmptyString(props.id)) {
    return true;
  }
  if (options?.allowTitle && hasNonEmptyString(props.title)) {
    return true;
  }
  return false;
}

/**
 * Recursively checks whether a ReactNode contains accessible text content
 * (visible text, `sr-only` text, or child elements with an accessible name),
 * skipping nodes marked with `aria-hidden`.
 */
export function hasAccessibleChildren(node: React.ReactNode): boolean {
  if (typeof node === "string") {
    return node.trim().length > 0;
  }
  if (typeof node === "number") {
    return true;
  }
  if (Array.isArray(node)) {
    return node.some((child) => hasAccessibleChildren(child));
  }
  if (node && typeof node === "object" && "props" in node) {
    const props = (node as { props?: Record<string, unknown> }).props;
    if (!props) {
      return false;
    }
    if (props["aria-hidden"] === true || props["aria-hidden"] === "true") {
      return false;
    }
    if (
      hasNonEmptyString(props["aria-label"]) ||
      hasNonEmptyString(props["aria-labelledby"]) ||
      hasNonEmptyString(props.title)
    ) {
      return true;
    }
    return hasAccessibleChildren(props.children as React.ReactNode);
  }
  return false;
}

export function isIconButtonSize(size: string | null | undefined): boolean {
  return size === "icon" || size === "icon-xs" || size === "icon-sm" || size === "icon-lg";
}

/**
 * Emits a development-only warning when an interactive primitive lacks an
 * accessible name (WCAG 2.2 SC 4.1.2 / ARIA14 / ARIA16).
 */
export function warnMissingAccessibleName(componentName: string, hint: string): void {
  if (process.env.NODE_ENV === "production") {
    return;
  }
  console.warn(`[a11y] <${componentName}> is missing an accessible name. ${hint}`);
}
