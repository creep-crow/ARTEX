"use client";

import * as React from "react";

import { useConfirm } from "@/components/confirm-dialog-provider";
import {
  createUnsavedCloseGuard,
  type UnsavedCloseConfirmCopy,
  type UnsavedCloseGuard,
} from "@/lib/unsaved-close-guard";

export interface UseUnsavedCloseGuardOptions {
  /** Whether the drawer currently has unsaved changes. */
  dirty: boolean;
  /** Called when closing a clean drawer, after confirming discard, or via `closeImmediately()`. */
  onClose: () => void;
  /** Optional handler called when `onOpenChange(true)` fires (e.g. via `SheetTrigger`). */
  onOpen?: () => void;
  /** Optional custom confirmation dialog copy (defaults to standard plain-Chinese copy). */
  copy?: UnsavedCloseConfirmCopy;
}

export interface UseUnsavedCloseGuardResult {
  handleOpenChange: (nextOpen: boolean) => void;
  requestClose: () => Promise<boolean>;
  closeImmediately: () => void;
}

export function useUnsavedCloseGuard({
  dirty,
  onClose,
  onOpen,
  copy,
}: UseUnsavedCloseGuardOptions): UseUnsavedCloseGuardResult {
  const confirm = useConfirm();
  const dirtyRef = React.useRef(dirty);
  const onCloseRef = React.useRef(onClose);
  const onOpenRef = React.useRef(onOpen);
  const copyRef = React.useRef(copy);
  const confirmRef = React.useRef(confirm);
  const guardRef = React.useRef<UnsavedCloseGuard | null>(null);

  React.useLayoutEffect(() => {
    dirtyRef.current = dirty;
    onCloseRef.current = onClose;
    onOpenRef.current = onOpen;
    copyRef.current = copy;
    confirmRef.current = confirm;
  });

  const getGuard = React.useCallback(() => {
    if (!guardRef.current) {
      guardRef.current = createUnsavedCloseGuard({
        isDirty: () => dirtyRef.current,
        confirm: (opts) => confirmRef.current(opts),
        onClose: () => onCloseRef.current(),
        onOpen: () => onOpenRef.current?.(),
        getCopy: () => copyRef.current,
      });
    }
    return guardRef.current;
  }, []);

  const handleOpenChange = React.useCallback(
    (nextOpen: boolean) => {
      getGuard().handleOpenChange(nextOpen);
    },
    [getGuard],
  );

  const requestClose = React.useCallback(() => {
    return getGuard().requestClose();
  }, [getGuard]);

  const closeImmediately = React.useCallback(() => {
    getGuard().closeImmediately();
  }, [getGuard]);

  return { handleOpenChange, requestClose, closeImmediately };
}
