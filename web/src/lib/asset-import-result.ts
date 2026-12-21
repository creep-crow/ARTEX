import type { AssetImportCommitStatus, AssetImportResponse } from "./types";

export interface AssetImportCommitSummary {
  status: AssetImportCommitStatus;
  importedServices: number;
  importedEndpoints: number;
  failedServices: number;
  failedEndpoints: number;
  bannerText: string;
  toastText: string;
  showAssetsLink: boolean;
}

function formatCompanySuffix(res: AssetImportResponse, importedTotal: number): { suffix: string; linkFailed: boolean } {
  const hasCompany = Boolean(res.company_id) || Boolean(res.company_name);
  if (!hasCompany) {
    return { suffix: "", linkFailed: false };
  }
  const label = res.company_name ? `「${res.company_name}」` : "";
  const linkError = res.company_link_error?.trim();
  const scopeSaved = Boolean(res.company_scope_saved);
  const linkedAssets = res.company_linked_assets ?? 0;
  const unchangedAssets = res.company_unchanged_assets ?? 0;

  if (linkError) {
    if (scopeSaved) {
      return { suffix: `，企业${label}部分范围规则未保存（${linkError}）`, linkFailed: true };
    }
    return { suffix: `，但企业${label}关联失败（${linkError}）`, linkFailed: true };
  }

  // Zero records written: never claim records were linked to the company,
  // even if scope rules were saved or a synthetic payload set company_linked=true.
  if (importedTotal === 0) {
    if (scopeSaved) {
      return { suffix: `，已保存企业${label}范围规则，但无记录入库`, linkFailed: false };
    }
    return { suffix: `，未确认关联企业${label}`, linkFailed: false };
  }

  // Existing explicit company ownership preserved on some or all written records.
  if (unchangedAssets > 0) {
    const scopePrefix = scopeSaved ? `已保存企业${label}范围规则，` : "";
    if (linkedAssets > 0) {
      return {
        suffix: `，${scopePrefix}${linkedAssets} 条记录已归属，${unchangedAssets} 条已有记录保留原有企业归属`,
        linkFailed: false,
      };
    }
    return {
      suffix: `，${scopePrefix}已有记录保留原有企业归属`,
      linkFailed: false,
    };
  }

  if (res.company_linked) {
    return { suffix: `，并已关联企业${label}`, linkFailed: false };
  }

  if (scopeSaved) {
    return { suffix: `，已保存企业${label}范围规则，记录归属未确认`, linkFailed: false };
  }

  return { suffix: `，企业${label}归属未确认`, linkFailed: false };
}

/**
 * Summarizes a non-dry-run asset import response without ever falling back
 * omitted/zero imported counts to the parsed totals.
 */
export function summarizeAssetImportCommit(res: AssetImportResponse): AssetImportCommitSummary {
  const importedServices = res.imported_services ?? 0;
  const importedEndpoints = res.imported_endpoints ?? 0;
  const importedTotal = importedServices + importedEndpoints;

  const failedServices = res.failed_services ?? Math.max(0, res.services_total - importedServices);
  const failedEndpoints = res.failed_endpoints ?? Math.max(0, res.endpoints_total - importedEndpoints);
  const failedTotal = failedServices + failedEndpoints;

  const { suffix: companySuffix, linkFailed } = formatCompanySuffix(res, importedTotal);

  let status: AssetImportCommitStatus;
  if (importedTotal === 0) {
    status = "failed";
  } else if (failedTotal > 0 || linkFailed || res.commit_status === "partial") {
    status = "partial";
  } else if (res.commit_status === "failed") {
    status = "failed";
  } else {
    status = "success";
  }

  if (status === "failed") {
    const failDetail = failedTotal > 0 ? `（失败 ${failedServices} 个服务、${failedEndpoints} 个接口）` : "";
    const text = `入库失败：已入库 0 个服务、0 个接口${failDetail}${companySuffix}。`;
    return {
      status,
      importedServices,
      importedEndpoints,
      failedServices,
      failedEndpoints,
      bannerText: text,
      toastText: text,
      showAssetsLink: false,
    };
  }

  if (status === "partial") {
    const failDetail = failedTotal > 0 ? `，失败 ${failedServices} 个服务、${failedEndpoints} 个接口` : "";
    const text = `部分入库成功：已入库 ${importedServices} 个服务、${importedEndpoints} 个接口${failDetail}${companySuffix}。`;
    return {
      status,
      importedServices,
      importedEndpoints,
      failedServices,
      failedEndpoints,
      bannerText: text,
      toastText: text,
      showAssetsLink: true,
    };
  }

  const text = `已成功入库 ${importedServices} 个服务、${importedEndpoints} 个接口${companySuffix}。`;
  return {
    status,
    importedServices,
    importedEndpoints,
    failedServices,
    failedEndpoints,
    bannerText: text,
    toastText: text,
    showAssetsLink: true,
  };
}
