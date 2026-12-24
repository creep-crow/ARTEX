"use client"

import * as React from "react"

import { markFieldControl, useFieldControl } from "@/components/ui/field"
import { hasAccessibleNameProps, warnMissingAccessibleName } from "@/lib/accessible-name"
import { cn } from "@/lib/utils"

function Input({
  className,
  type,
  id,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: React.ComponentProps<"input">) {
  const {
    id: resolvedId,
    "aria-describedby": resolvedDescribedBy,
    "aria-invalid": resolvedInvalid,
  } = useFieldControl({
    id,
    "aria-describedby": ariaDescribedBy,
    "aria-invalid": ariaInvalid,
    "aria-label": props["aria-label"],
    "aria-labelledby": props["aria-labelledby"],
  })

  if (
    process.env.NODE_ENV !== "production" &&
    type !== "hidden" &&
    !hasAccessibleNameProps({ ...props, id: resolvedId })
  ) {
    warnMissingAccessibleName(
      "Input",
      'Provide "aria-label", "aria-labelledby", an "id" paired with <Label htmlFor>, or wrap in <Field>.'
    )
  }

  return (
    <input
      type={type}
      id={resolvedId}
      aria-describedby={resolvedDescribedBy}
      aria-invalid={resolvedInvalid}
      data-slot="input"
      className={cn(
        "h-8 w-full min-w-0 rounded-lg border border-input bg-transparent px-2.5 py-1 text-base transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40",
        className
      )}
      {...props}
    />
  )
}

markFieldControl(Input)

export { Input }
