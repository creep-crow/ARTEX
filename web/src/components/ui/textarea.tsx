"use client"

import * as React from "react"

import { markFieldControl, useFieldControl } from "@/components/ui/field"
import { hasAccessibleNameProps, warnMissingAccessibleName } from "@/lib/accessible-name"
import { cn } from "@/lib/utils"

function Textarea({
  className,
  id,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: React.ComponentProps<"textarea">) {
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
    !hasAccessibleNameProps({ ...props, id: resolvedId })
  ) {
    warnMissingAccessibleName(
      "Textarea",
      'Provide "aria-label", "aria-labelledby", an "id" paired with <Label htmlFor>, or wrap in <Field>.'
    )
  }

  return (
    <textarea
      id={resolvedId}
      aria-describedby={resolvedDescribedBy}
      aria-invalid={resolvedInvalid}
      data-slot="textarea"
      className={cn(
        // field-sizing-content auto-grows the textarea to its content; cap the
        // growth (and scroll past it) so a large paste can't blow a dialog past the
        // viewport. Call sites can override via a max-h-* class (twMerge wins).
        "flex field-sizing-content max-h-[45vh] min-h-16 w-full overflow-auto rounded-lg border border-input bg-transparent px-2.5 py-2 text-base transition-colors outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40",
        className
      )}
      {...props}
    />
  )
}

markFieldControl(Textarea)

export { Textarea }
