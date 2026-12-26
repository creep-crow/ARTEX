import type { ConfirmOptions } from "./confirm-dialog";

export interface UnsavedCloseConfirmCopy {
  title?: string;
  description?: string;
  confirmLabel?: string;
  cancelLabel?: string;
}

export const DEFAULT_UNSAVED_CLOSE_CONFIRM: Required<UnsavedCloseConfirmCopy> = {
  title: "放弃未保存的修改？",
  description: "当前存在未保存的修改，关闭后这些内容将被丢弃且无法恢复。",
  confirmLabel: "放弃修改",
  cancelLabel: "取消",
};

export interface UnsavedCloseGuardParams {
  isDirty: () => boolean;
  confirm: (options: ConfirmOptions) => Promise<boolean>;
  onClose: () => void;
  onOpen?: () => void;
  getCopy?: () => UnsavedCloseConfirmCopy | undefined;
}

export interface UnsavedCloseGuard {
  /** Pass directly to Radix `Sheet` / `Dialog` `onOpenChange`. */
  handleOpenChange: (nextOpen: boolean) => void;
  /** Request closing (e.g. from a footer Cancel button). Prompts if dirty. */
  requestClose: () => Promise<boolean>;
  /** Bypass the dirty check and close immediately (e.g. after a successful save). */
  closeImmediately: () => void;
  /** Whether a discard confirmation dialog is currently awaiting user choice. */
  isConfirming: () => boolean;
}

export function createUnsavedCloseGuard(params: UnsavedCloseGuardParams): UnsavedCloseGuard {
  let confirming = false;

  async function requestClose(): Promise<boolean> {
    if (confirming) {
      return false;
    }
    if (!params.isDirty()) {
      params.onClose();
      return true;
    }

    confirming = true;
    try {
      const copy = params.getCopy?.();
      const confirmed = await params.confirm({
        title: copy?.title ?? DEFAULT_UNSAVED_CLOSE_CONFIRM.title,
        description: copy?.description ?? DEFAULT_UNSAVED_CLOSE_CONFIRM.description,
        confirmLabel: copy?.confirmLabel ?? DEFAULT_UNSAVED_CLOSE_CONFIRM.confirmLabel,
        cancelLabel: copy?.cancelLabel ?? DEFAULT_UNSAVED_CLOSE_CONFIRM.cancelLabel,
        variant: "destructive",
      });
      if (confirmed) {
        params.onClose();
        return true;
      }
      return false;
    } finally {
      confirming = false;
    }
  }

  function handleOpenChange(nextOpen: boolean) {
    if (nextOpen) {
      params.onOpen?.();
      return;
    }
    void requestClose();
  }

  function closeImmediately() {
    params.onClose();
  }

  return {
    handleOpenChange,
    requestClose,
    closeImmediately,
    isConfirming: () => confirming,
  };
}
