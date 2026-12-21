"use client";

import * as React from "react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Spinner } from "@/components/ui/spinner";
import { type ConfirmDialogState, type ConfirmOptions, createConfirmController } from "@/lib/confirm-dialog";
import { cn } from "@/lib/utils";

type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>;

const ConfirmContext = React.createContext<ConfirmFn | null>(null);

export function useConfirm(): ConfirmFn {
  const ctx = React.useContext(ConfirmContext);
  if (!ctx) {
    throw new Error("useConfirm must be used within ConfirmDialogProvider");
  }
  return ctx;
}

export function ConfirmDialogProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const controllerRef = React.useRef<ReturnType<typeof createConfirmController> | null>(null);
  if (!controllerRef.current) {
    controllerRef.current = createConfirmController();
  }
  const controller = controllerRef.current;

  const [state, setState] = React.useState<ConfirmDialogState>(() => controller.getState());
  const cancelRef = React.useRef<HTMLButtonElement>(null);

  React.useEffect(() => {
    const unsub = controller.subscribe(setState);
    return () => {
      unsub();
      controller.dispose();
    };
  }, [controller]);

  const confirm = React.useCallback((options: ConfirmOptions) => controller.request(options), [controller]);

  const opts = state.options;
  const isDestructive = opts?.variant === "destructive";
  const cancelLabel = opts?.cancelLabel ?? "取消";
  const confirmLabel = opts?.confirmLabel ?? (isDestructive ? "确认删除" : "确认");
  const impacts = opts?.impacts?.filter((item) => item.trim().length > 0) ?? [];

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <AlertDialog
        open={state.open}
        onOpenChange={(next) => {
          if (!next && !state.pending) {
            controller.cancel();
          }
        }}
      >
        <AlertDialogContent
          className="gap-0 overflow-hidden p-0 sm:max-w-[440px]"
          onClick={(e) => e.stopPropagation()}
          onOverlayClick={() => {
            if (!state.pending) {
              controller.cancel();
            }
          }}
          onEscapeKeyDown={(e) => {
            if (state.pending) {
              e.preventDefault();
            }
          }}
          onOpenAutoFocus={(e) => {
            if (isDestructive) {
              e.preventDefault();
              cancelRef.current?.focus();
            }
          }}
        >
          <AlertDialogHeader className="place-items-start gap-2 p-6 text-left">
            <AlertDialogTitle className="font-semibold text-base leading-snug">{opts?.title}</AlertDialogTitle>
            {(opts?.description || impacts.length > 0) && (
              <AlertDialogDescription asChild>
                <div className="space-y-3 text-muted-foreground text-sm leading-relaxed [overflow-wrap:anywhere]">
                  {opts?.description && <p>{opts.description}</p>}
                  {impacts.length > 0 && (
                    <ul className="list-disc space-y-1.5 rounded-lg border border-border/80 bg-muted/40 py-2.5 pr-3 pl-7 text-foreground/85 text-xs leading-relaxed">
                      {impacts.map((impact) => (
                        <li key={impact}>{impact}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </AlertDialogDescription>
            )}
          </AlertDialogHeader>

          <AlertDialogFooter className="mx-0 mb-0 gap-2 border-t bg-muted/30 px-6 py-4">
            <AlertDialogCancel
              ref={cancelRef}
              disabled={state.pending}
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                controller.cancel();
              }}
            >
              {cancelLabel}
            </AlertDialogCancel>
            <AlertDialogAction
              variant={isDestructive ? "destructive" : "default"}
              className={cn(
                isDestructive &&
                  "bg-destructive text-white hover:bg-destructive/90 focus-visible:ring-destructive/30 dark:bg-destructive dark:text-white dark:hover:bg-destructive/90",
              )}
              disabled={state.pending}
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                void controller.confirm();
              }}
            >
              {state.pending && <Spinner data-icon="inline-start" />}
              {confirmLabel}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </ConfirmContext.Provider>
  );
}
