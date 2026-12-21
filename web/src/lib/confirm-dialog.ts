export type ConfirmVariant = "default" | "destructive";

export interface ConfirmOptions {
  title: string;
  description?: string;
  impacts?: string[];
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: ConfirmVariant;
  /**
   * Optional async callback executed when the user confirms. While it runs, the
   * dialog stays open in a pending state, buttons are disabled, Escape/overlay
   * dismissal is blocked, and duplicate clicks are ignored.
   */
  onConfirm?: () => Promise<void> | void;
}

export interface ConfirmDialogState {
  open: boolean;
  pending: boolean;
  options: ConfirmOptions | null;
}

export interface ConfirmController {
  getState: () => ConfirmDialogState;
  subscribe: (listener: (state: ConfirmDialogState) => void) => () => void;
  request: (options: ConfirmOptions) => Promise<boolean>;
  confirm: () => Promise<void>;
  cancel: () => void;
  dispose: () => void;
}

export function createConfirmController(): ConfirmController {
  let state: ConfirmDialogState = {
    open: false,
    pending: false,
    options: null,
  };
  let activeResolve: ((value: boolean) => void) | null = null;
  let activeReject: ((reason?: unknown) => void) | null = null;
  let confirming = false;
  const listeners = new Set<(next: ConfirmDialogState) => void>();

  function emit(next: ConfirmDialogState) {
    state = next;
    for (const listener of listeners) {
      listener(state);
    }
  }

  function clearActive() {
    activeResolve = null;
    activeReject = null;
    confirming = false;
    emit({ open: false, pending: false, options: null });
  }

  function request(options: ConfirmOptions): Promise<boolean> {
    if (state.open || confirming) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve, reject) => {
      activeResolve = resolve;
      activeReject = reject;
      emit({ open: true, pending: false, options });
    });
  }

  function cancel() {
    if (!state.open || state.pending || confirming) return;
    const resolve = activeResolve;
    clearActive();
    resolve?.(false);
  }

  async function confirm() {
    if (!state.open || state.pending || confirming) return;
    confirming = true;
    const currentOptions = state.options;
    const resolve = activeResolve;
    const reject = activeReject;

    if (!currentOptions?.onConfirm) {
      clearActive();
      resolve?.(true);
      return;
    }

    emit({ open: true, pending: true, options: currentOptions });
    try {
      await currentOptions.onConfirm();
      clearActive();
      resolve?.(true);
    } catch (err) {
      clearActive();
      reject?.(err);
    }
  }

  function dispose() {
    const resolve = activeResolve;
    clearActive();
    resolve?.(false);
    listeners.clear();
  }

  function subscribe(listener: (next: ConfirmDialogState) => void) {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return {
    getState: () => state,
    subscribe,
    request,
    confirm,
    cancel,
    dispose,
  };
}
