"use client";

import * as React from "react";

import {
  type ComposerDraft,
  type ComposerDraftStore,
  composerDraftStore,
  EMPTY_COMPOSER_DRAFT,
} from "@/lib/composer-drafts";

const getServerSnapshot = (): ComposerDraft => EMPTY_COMPOSER_DRAFT;

/**
 * Subscribes a composer component to a single task/session draft key without
 * lifting draft state into parent transcript views.
 */
export function useComposerDraft(key: string, store: ComposerDraftStore = composerDraftStore): ComposerDraft {
  const subscribe = React.useCallback((listener: () => void) => store.subscribe(key, listener), [store, key]);
  const getSnapshot = React.useCallback(() => store.get(key), [store, key]);
  return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}
