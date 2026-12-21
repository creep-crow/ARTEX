import {
  ApiError,
  defaultMessageForStatus,
  formatApiError,
  isApiError,
  isNetworkApiError,
  isNotFoundError,
} from "./api-error.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("ApiError preserves status, path, method, detail, and network classification", () => {
  const err = new ApiError({
    message: "任务不存在",
    status: 404,
    path: "/tasks/42",
    method: "GET",
    detail: "task not found",
  });
  assert.equal(err instanceof Error, true);
  assert.equal(isApiError(err), true);
  assert.equal(err.status, 404);
  assert.equal(err.path, "/tasks/42");
  assert.equal(err.method, "GET");
  assert.equal(err.isNetworkError, false);
  assert.equal(err.detail, "task not found");
  assert.equal(isNotFoundError(err), true);
  assert.equal(isNetworkApiError(err), false);
});

test("isNotFoundError distinguishes HTTP 404 from HTTP 500 and network errors", () => {
  const notFound = new ApiError({ message: "not found", status: 404, path: "/tasks/1" });
  const serverErr = new ApiError({ message: "server error", status: 500, path: "/tasks/1" });
  const networkErr = new ApiError({
    message: "network failed",
    status: null,
    path: "/tasks/1",
    isNetworkError: true,
  });

  assert.equal(isNotFoundError(notFound), true);
  assert.equal(isNotFoundError(serverErr), false);
  assert.equal(isNotFoundError(networkErr), false);
  assert.equal(isNetworkApiError(networkErr), true);
  assert.equal(isNotFoundError(new Error("plain error")), false);
});

test("formatApiError returns plain Chinese copy without raw internal codes or stack traces", () => {
  const networkErr = new ApiError({
    message: "TypeError: Failed to fetch",
    status: null,
    path: "/tasks",
    isNetworkError: true,
  });
  assert.equal(formatApiError(networkErr), "无法连接到服务，请检查网络或后端状态后重试");

  const serverErr = new ApiError({
    message: "GET /tasks: 500",
    status: 500,
    path: "/tasks",
    detail: "pq: connection refused",
  });
  assert.equal(formatApiError(serverErr), defaultMessageForStatus(500));

  const badRequest = new ApiError({
    message: "名称不能为空",
    status: 400,
    path: "/tasks",
    detail: "名称不能为空",
  });
  assert.equal(formatApiError(badRequest), "名称不能为空");

  const rawError = new Error("GET /tasks: 502");
  assert.equal(formatApiError(rawError, "加载失败"), "加载失败");
});
