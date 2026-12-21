export interface ApiErrorOptions {
  message: string;
  status: number | null;
  path: string;
  method?: string;
  isNetworkError?: boolean;
  detail?: string;
  cause?: unknown;
}

export class ApiError extends Error {
  readonly status: number | null;
  readonly path: string;
  readonly method: string;
  readonly isNetworkError: boolean;
  readonly detail?: string;

  constructor(options: ApiErrorOptions) {
    super(options.message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "ApiError";
    this.status = options.status;
    this.path = options.path;
    this.method = options.method ?? "GET";
    this.isNetworkError = options.isNetworkError ?? false;
    this.detail = options.detail;
  }
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}

export function isNotFoundError(error: unknown): boolean {
  return isApiError(error) && !error.isNetworkError && error.status === 404;
}

export function isNetworkApiError(error: unknown): boolean {
  return isApiError(error) && error.isNetworkError;
}

export function defaultMessageForStatus(status: number): string {
  if (status === 401) return "登录状态已过期，请重新登录";
  if (status === 403) return "没有权限执行此操作";
  if (status === 404) return "请求的资源不存在或已被删除";
  if (status === 408 || status === 504) return "服务响应超时，请稍后重试";
  if (status === 429) return "请求过于频繁，请稍后再试";
  if (status >= 500) return "服务暂时不可用，请稍后重试";
  return "请求失败，请稍后重试";
}

function looksLikeInternalMessage(message: string): boolean {
  const trimmed = message.trim();
  if (!trimmed) return true;
  if (trimmed.includes("\n") || trimmed.includes("at ") || trimmed.includes("Error:")) return true;
  if (/^(GET|POST|PUT|PATCH|DELETE)\s+\//i.test(trimmed)) return true;
  return false;
}

export function formatApiError(error: unknown, fallback = "请求失败，请稍后重试"): string {
  if (isApiError(error)) {
    if (error.isNetworkError) {
      return "无法连接到服务，请检查网络或后端状态后重试";
    }
    if (error.status !== null) {
      if (error.status >= 500 || error.status === 401 || error.status === 403 || error.status === 404) {
        return defaultMessageForStatus(error.status);
      }
      if (error.detail && !looksLikeInternalMessage(error.detail)) {
        return error.detail;
      }
      return defaultMessageForStatus(error.status);
    }
    return fallback;
  }
  if (error instanceof Error && error.message.trim() && !looksLikeInternalMessage(error.message)) {
    return error.message.trim();
  }
  return fallback;
}
