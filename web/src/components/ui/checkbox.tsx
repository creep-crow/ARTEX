"use client"

import * as React from "react"
import { Checkbox as CheckboxPrimitive } from "radix-ui"

import { markFieldControl, useFieldControl } from "@/components/ui/field"
import { hasAccessibleNameProps, warnMissingAccessibleName } from "@/lib/accessible-name"
import { cn } from "@/lib/utils"
import { CheckIcon, MinusIcon } from "lucide-react"

function Checkbox({
  className,
  id,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: React.ComponentProps<typeof CheckboxPrimitive.Root>) {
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
      "Checkbox",
      'Provide "aria-label", "aria-labelledby", an "id" paired with <Label htmlFor>, or wrap in <Field>.'
    )
  }

  return (
    <CheckboxPrimitive.Root
      id={resolvedId}
      aria-describedby={resolvedDescribedBy}
      aria-invalid={resolvedInvalid}
      data-slot="checkbox"
      className={cn(
        "peer group/checkbox relative inline-flex min-h-6 min-w-6 shrink-0 items-center justify-center rounded-[4px] outline-none group-has-disabled/field:opacity-50 disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    >
      <span
        data-slot="checkbox-box"
        className="flex size-4 items-center justify-center rounded-[4px] border border-input transition-colors group-focus-visible/checkbox:border-ring group-focus-visible/checkbox:ring-3 group-focus-visible/checkbox:ring-ring/50 group-aria-invalid/checkbox:border-destructive group-aria-invalid/checkbox:ring-3 group-aria-invalid/checkbox:ring-destructive/20 group-aria-invalid/checkbox:group-aria-checked/checkbox:border-primary dark:bg-input/30 dark:group-aria-invalid/checkbox:border-destructive/50 dark:group-aria-invalid/checkbox:ring-destructive/40 group-data-[state=checked]/checkbox:border-primary group-data-[state=checked]/checkbox:bg-primary group-data-[state=checked]/checkbox:text-primary-foreground dark:group-data-[state=checked]/checkbox:bg-primary"
      >
        <CheckboxPrimitive.Indicator
          data-slot="checkbox-indicator"
          className="group/checkbox-indicator grid place-content-center text-current transition-none [&>svg]:size-3.5"
        >
          <CheckIcon className="group-data-[state=indeterminate]/checkbox-indicator:hidden" />
          <MinusIcon className="hidden group-data-[state=indeterminate]/checkbox-indicator:block" />
        </CheckboxPrimitive.Indicator>
      </span>
    </CheckboxPrimitive.Root>
  )
}

markFieldControl(Checkbox)

export { Checkbox }
