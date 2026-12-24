"use client"

import * as React from "react"
import { Switch as SwitchPrimitive } from "radix-ui"

import { markFieldControl, useFieldControl } from "@/components/ui/field"
import { hasAccessibleNameProps, warnMissingAccessibleName } from "@/lib/accessible-name"
import { cn } from "@/lib/utils"

function Switch({
  className,
  size = "default",
  id,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: React.ComponentProps<typeof SwitchPrimitive.Root> & {
  size?: "sm" | "default"
}) {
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
      "Switch",
      'Provide "aria-label", "aria-labelledby", an "id" paired with <Label htmlFor>, or wrap in <Field>.'
    )
  }

  return (
    <SwitchPrimitive.Root
      id={resolvedId}
      aria-describedby={resolvedDescribedBy}
      aria-invalid={resolvedInvalid}
      data-slot="switch"
      data-size={size}
      className={cn(
        "peer group/switch relative inline-flex min-h-6 min-w-6 shrink-0 items-center justify-center rounded-full outline-none data-disabled:cursor-not-allowed data-disabled:opacity-50",
        className
      )}
      {...props}
    >
      <span
        data-slot="switch-track"
        className="inline-flex shrink-0 items-center rounded-full border border-transparent transition-all group-focus-visible/switch:border-ring group-focus-visible/switch:ring-3 group-focus-visible/switch:ring-ring/50 group-aria-invalid/switch:border-destructive group-aria-invalid/switch:ring-3 group-aria-invalid/switch:ring-destructive/20 group-data-[size=default]/switch:h-[18.4px] group-data-[size=default]/switch:w-[32px] group-data-[size=sm]/switch:h-[14px] group-data-[size=sm]/switch:w-[24px] dark:group-aria-invalid/switch:border-destructive/50 dark:group-aria-invalid/switch:ring-destructive/40 group-data-[state=checked]/switch:bg-primary group-data-[state=unchecked]/switch:bg-input dark:group-data-[state=unchecked]/switch:bg-input/80"
      >
        <SwitchPrimitive.Thumb
          data-slot="switch-thumb"
          className="pointer-events-none block rounded-full bg-background ring-0 transition-transform group-data-[size=default]/switch:size-4 group-data-[size=sm]/switch:size-3 group-data-[size=default]/switch:data-checked:translate-x-[calc(100%-2px)] group-data-[size=sm]/switch:data-checked:translate-x-[calc(100%-2px)] dark:data-checked:bg-primary-foreground group-data-[size=default]/switch:data-unchecked:translate-x-0 group-data-[size=sm]/switch:data-unchecked:translate-x-0 dark:data-unchecked:bg-foreground"
        />
      </span>
    </SwitchPrimitive.Root>
  )
}

markFieldControl(Switch)

export { Switch }
