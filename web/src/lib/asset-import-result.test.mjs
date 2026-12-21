import { summarizeAssetImportCommit } from "./asset-import-result.ts";
import assert from "node:assert/strict";
import test from "node:test";

function baseResponse(overrides = {}) {
  return {
    dry_run: false,
    committed: false,
    detected_format: "openapi",
    detected_label: "OpenAPI 3.0",
    services_total: 2,
    endpoints_total: 3,
    total_assets: 5,
    new_count: 5,
    existing_count: 0,
    error_count: 0,
    truncated: false,
    total_before_cap: 5,
    items: [],
    errors: [],
    ...overrides,
  };
}

test("partial success: 2 services succeed and 3 endpoints fail reports 0 endpoints, never falls back to parsed total", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: false,
      commit_status: "partial",
      imported_services: 2,
      imported_endpoints: 0,
      failed_services: 0,
      failed_endpoints: 3,
      error_count: 3,
    }),
  );

  assert.equal(summary.status, "partial");
  assert.equal(summary.importedServices, 2);
  assert.equal(summary.importedEndpoints, 0);
  assert.equal(summary.failedServices, 0);
  assert.equal(summary.failedEndpoints, 3);
  assert.equal(summary.showAssetsLink, true);
  assert.match(summary.bannerText, /部分入库成功/);
  assert.match(summary.bannerText, /2 个服务、0 个接口/);
  assert.match(summary.bannerText, /失败 0 个服务、3 个接口/);
});

test("omitted imported_endpoints still defaults to 0 instead of endpoints_total", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: true,
      imported_services: 2,
      // imported_endpoints intentionally omitted
    }),
  );

  assert.equal(summary.status, "partial");
  assert.equal(summary.importedServices, 2);
  assert.equal(summary.importedEndpoints, 0);
  assert.equal(summary.failedEndpoints, 3);
  assert.match(summary.bannerText, /2 个服务、0 个接口/);
});

test("total failure when 0 services and 0 endpoints are written", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: false,
      commit_status: "failed",
      imported_services: 0,
      imported_endpoints: 0,
      failed_services: 2,
      failed_endpoints: 3,
      error_count: 5,
    }),
  );

  assert.equal(summary.status, "failed");
  assert.equal(summary.showAssetsLink, false);
  assert.match(summary.bannerText, /^入库失败/);
  assert.match(summary.bannerText, /0 个服务、0 个接口/);
  assert.match(summary.bannerText, /失败 2 个服务、3 个接口/);
});

test("company linking failure does not claim the company was linked", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: false,
      commit_status: "partial",
      imported_services: 2,
      imported_endpoints: 3,
      failed_services: 0,
      failed_endpoints: 0,
      company_id: 7,
      company_name: "Acme",
      company_linked: false,
      company_link_error: "scope limit exceeded",
    }),
  );

  assert.equal(summary.status, "partial");
  assert.equal(summary.showAssetsLink, true);
  assert.match(summary.bannerText, /企业「Acme」关联失败（scope limit exceeded）/);
  assert.doesNotMatch(summary.bannerText, /并已关联企业/);
});

test("full success with linked company reports exact counts and linked company", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: true,
      commit_status: "success",
      imported_services: 2,
      imported_endpoints: 3,
      failed_services: 0,
      failed_endpoints: 0,
      company_id: 7,
      company_name: "Acme",
      company_scope_saved: true,
      company_linked: true,
      company_linked_assets: 5,
      company_unchanged_assets: 0,
    }),
  );

  assert.equal(summary.status, "success");
  assert.equal(summary.showAssetsLink, true);
  assert.equal(summary.bannerText, "已成功入库 2 个服务、3 个接口，并已关联企业「Acme」。");
});

test("zero writes never claims company was linked even if scope saved or synthetic company_linked is true", () => {
  const withScopeSaved = summarizeAssetImportCommit(
    baseResponse({
      committed: false,
      commit_status: "failed",
      imported_services: 0,
      imported_endpoints: 0,
      failed_services: 2,
      failed_endpoints: 3,
      company_id: 7,
      company_name: "Acme",
      company_scope_saved: true,
      company_linked: false,
    }),
  );

  assert.equal(withScopeSaved.status, "failed");
  assert.equal(withScopeSaved.showAssetsLink, false);
  assert.match(withScopeSaved.bannerText, /已入库 0 个服务、0 个接口/);
  assert.match(withScopeSaved.bannerText, /已保存企业「Acme」范围规则，但无记录入库/);
  assert.doesNotMatch(withScopeSaved.bannerText, /并已关联企业/);

  const syntheticTrue = summarizeAssetImportCommit(
    baseResponse({
      committed: false,
      commit_status: "failed",
      imported_services: 0,
      imported_endpoints: 0,
      failed_services: 2,
      failed_endpoints: 3,
      company_id: 7,
      company_name: "Acme",
      company_linked: true,
    }),
  );

  assert.equal(syntheticTrue.status, "failed");
  assert.doesNotMatch(syntheticTrue.bannerText, /并已关联企业/);
});

test("existing explicit company ownership preserved distinguishes scope save from record attribution", () => {
  const allUnchanged = summarizeAssetImportCommit(
    baseResponse({
      committed: true,
      commit_status: "success",
      imported_services: 2,
      imported_endpoints: 3,
      failed_services: 0,
      failed_endpoints: 0,
      company_id: 7,
      company_name: "Acme",
      company_scope_saved: true,
      company_linked: false,
      company_linked_assets: 0,
      company_unchanged_assets: 5,
    }),
  );

  assert.equal(allUnchanged.status, "success");
  assert.match(allUnchanged.bannerText, /已保存企业「Acme」范围规则，已有记录保留原有企业归属/);
  assert.doesNotMatch(allUnchanged.bannerText, /并已关联企业/);

  const mixed = summarizeAssetImportCommit(
    baseResponse({
      committed: true,
      commit_status: "success",
      imported_services: 2,
      imported_endpoints: 3,
      failed_services: 0,
      failed_endpoints: 0,
      company_id: 7,
      company_name: "Acme",
      company_scope_saved: true,
      company_linked: false,
      company_linked_assets: 2,
      company_unchanged_assets: 3,
    }),
  );

  assert.equal(mixed.status, "success");
  assert.match(mixed.bannerText, /2 条记录已归属，3 条已有记录保留原有企业归属/);
  assert.doesNotMatch(mixed.bannerText, /并已关联企业/);
});

test("scope saved with unconfirmed attribution does not claim company was linked", () => {
  const summary = summarizeAssetImportCommit(
    baseResponse({
      committed: true,
      commit_status: "success",
      imported_services: 2,
      imported_endpoints: 3,
      failed_services: 0,
      failed_endpoints: 0,
      company_id: 7,
      company_name: "Acme",
      company_scope_saved: true,
      company_linked: false,
    }),
  );

  assert.equal(summary.status, "success");
  assert.match(summary.bannerText, /已保存企业「Acme」范围规则，记录归属未确认/);
  assert.doesNotMatch(summary.bannerText, /并已关联企业/);
});
