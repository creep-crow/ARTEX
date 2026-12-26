import type { WorkspaceFile } from "./types";

export interface WorkspaceEditState {
  sessionId: number;
  file: WorkspaceFile;
  content: string;
  dirty: boolean;
  saving: boolean;
}

export interface WorkspaceSaveSnapshot {
  sessionId: number;
  path: string;
  content: string;
}

export function openWorkspaceEdit(file: WorkspaceFile, sessionId: number): WorkspaceEditState {
  return {
    sessionId,
    file,
    content: file.content ?? "",
    dirty: false,
    saving: false,
  };
}

export function updateWorkspaceEditContent(
  cur: WorkspaceEditState | null,
  nextContent: string,
): WorkspaceEditState | null {
  if (!cur) return cur;
  return {
    ...cur,
    content: nextContent,
    dirty: nextContent !== (cur.file.content ?? ""),
  };
}

export function createWorkspaceSaveSnapshot(edit: WorkspaceEditState): WorkspaceSaveSnapshot {
  return {
    sessionId: edit.sessionId,
    path: edit.file.path,
    content: edit.content,
  };
}

function isMatchingSession(cur: WorkspaceEditState | null, snapshot: WorkspaceSaveSnapshot): cur is WorkspaceEditState {
  return cur !== null && cur.sessionId === snapshot.sessionId && cur.file.path === snapshot.path;
}

export function beginWorkspaceSave(
  cur: WorkspaceEditState | null,
  snapshot: WorkspaceSaveSnapshot,
): WorkspaceEditState | null {
  if (!isMatchingSession(cur, snapshot)) return cur;
  return { ...cur, saving: true };
}

export function applyWorkspaceSaveSuccess(
  cur: WorkspaceEditState | null,
  snapshot: WorkspaceSaveSnapshot,
): WorkspaceEditState | null {
  if (!isMatchingSession(cur, snapshot)) return cur;
  return {
    ...cur,
    file: { ...cur.file, content: snapshot.content },
    dirty: cur.content !== snapshot.content,
    saving: false,
  };
}

export function applyWorkspaceSaveError(
  cur: WorkspaceEditState | null,
  snapshot: WorkspaceSaveSnapshot,
): WorkspaceEditState | null {
  if (!isMatchingSession(cur, snapshot)) return cur;
  return { ...cur, saving: false };
}

export async function executeWorkspaceSave(params: {
  snapshot: WorkspaceSaveSnapshot;
  setState: (updater: (cur: WorkspaceEditState | null) => WorkspaceEditState | null) => void;
  writeFile: (path: string, content: string) => Promise<unknown>;
  onSuccess?: (snapshot: WorkspaceSaveSnapshot) => void;
  onError?: (err: unknown, snapshot: WorkspaceSaveSnapshot) => void;
}): Promise<boolean> {
  const { snapshot, setState, writeFile, onSuccess, onError } = params;
  setState((cur) => beginWorkspaceSave(cur, snapshot));
  try {
    await writeFile(snapshot.path, snapshot.content);
    setState((cur) => applyWorkspaceSaveSuccess(cur, snapshot));
    onSuccess?.(snapshot);
    return true;
  } catch (err) {
    setState((cur) => applyWorkspaceSaveError(cur, snapshot));
    onError?.(err, snapshot);
    return false;
  }
}
