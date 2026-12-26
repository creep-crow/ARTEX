export type JsonTokenKind =
  | "lbrace"
  | "rbrace"
  | "lbracket"
  | "rbracket"
  | "colon"
  | "comma"
  | "string"
  | "number"
  | "literal";

export interface JsonToken {
  kind: JsonTokenKind;
  start: number;
  end: number;
}

export declare const MAX_JSON_DEPTH: number;

export declare const BLOB_MARKER_RE: RegExp;

export declare function tokenizeJsonSpans(input: string): JsonToken[] | null;
