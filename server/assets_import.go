package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type assetImportItem struct {
	Type       string        `json:"type"` // "service" | "endpoint"
	Method     string        `json:"method,omitempty"`
	URL        string        `json:"url"`
	PageTitle  string        `json:"page_title,omitempty"`
	Params     []ImportParam `json:"params,omitempty"`
	ParamCount int           `json:"param_count"`
	Status     string        `json:"status"` // "new" | "existing"
}

type assetImportResponse struct {
	DryRun                 bool              `json:"dry_run"`
	Committed              bool              `json:"committed"`
	CommitStatus           string            `json:"commit_status,omitempty"` // "success" | "partial" | "failed"
	DetectedFormat         string            `json:"detected_format"`
	DetectedLabel          string            `json:"detected_label"`
	Filename               string            `json:"filename,omitempty"`
	ServicesTotal          int               `json:"services_total"`
	EndpointsTotal         int               `json:"endpoints_total"`
	TotalAssets            int               `json:"total_assets"`
	NewCount               int               `json:"new_count"`
	ExistingCount          int               `json:"existing_count"`
	ErrorCount             int               `json:"error_count"`
	Truncated              bool              `json:"truncated"`
	TotalBeforeCap         int               `json:"total_before_cap"`
	ImportedServices       int               `json:"imported_services"`
	ImportedEndpoints      int               `json:"imported_endpoints"`
	FailedServices         int               `json:"failed_services"`
	FailedEndpoints        int               `json:"failed_endpoints"`
	CompanyID              *int64            `json:"company_id,omitempty"`
	CompanyName            string            `json:"company_name,omitempty"`
	CompanyScopeSaved      bool              `json:"company_scope_saved,omitempty"`
	CompanyLinked          bool              `json:"company_linked,omitempty"`
	CompanyLinkedAssets    int               `json:"company_linked_assets,omitempty"`
	CompanyUnchangedAssets int               `json:"company_unchanged_assets,omitempty"`
	CompanyLinkError       string            `json:"company_link_error,omitempty"`
	Items                  []assetImportItem `json:"items"`
	Errors                 []ImportError     `json:"errors"`
}

type assetImportInput struct {
	raw       []byte
	filename  string
	remoteURL string
	format    string
	baseURL   string
	companyID int64
	dryRun    bool
}

// POST /api/assets/import
// Accepts multipart/form-data (file upload) or application/json (raw content or remote URL).
// Supports dry_run preview mode and commit mode with deduplication and optional company linking.
func (s *Server) importAssets(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}

	// Enforce 10 MB payload limit (+ 1 MB multipart overhead).
	r.Body = http.MaxBytesReader(w, r.Body, importMaxBytes+(1<<20))

	in, err := decodeAssetImportInput(r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, 413, fmt.Sprintf("上传内容超过 %d MB 大小限制", importMaxBytes>>20))
			return
		}
		writeErr(w, 400, err.Error())
		return
	}

	var company *db.Company
	if in.companyID > 0 {
		company, err = cs.GetCompany(in.companyID)
		if err != nil {
			writeErr(w, 500, "查询企业失败: "+err.Error())
			return
		}
		if company == nil {
			writeErr(w, 404, fmt.Sprintf("指定的企业不存在 (id=%d)", in.companyID))
			return
		}
	}

	raw := in.raw
	filename := in.filename
	if in.remoteURL != "" {
		fetched, remoteFile, ferr := fetchRemoteSpec(r.Context(), in.remoteURL)
		if ferr != nil {
			writeErr(w, 400, ferr.Error())
			return
		}
		raw = fetched
		if filename == "" {
			filename = remoteFile
		}
	}

	parsed, err := parseImportContent(raw, in.format, filename, in.baseURL)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// Check existing services and endpoints in Postgres for accurate deduplication status.
	svcURLs := make([]string, len(parsed.Services))
	for i, sv := range parsed.Services {
		svcURLs[i] = sv.URL
	}
	existingSvcs, err := as.ExistingHTTPServiceURLs(svcURLs)
	if err != nil {
		writeErr(w, 500, "查询已有服务失败: "+err.Error())
		return
	}

	epKeys := make([]db.EndpointLookupKey, len(parsed.Endpoints))
	for i, ep := range parsed.Endpoints {
		epKeys[i] = db.EndpointLookupKey{URL: ep.URL, Method: ep.Method}
	}
	existingEps, err := as.ExistingEndpoints(epKeys)
	if err != nil {
		writeErr(w, 500, "查询已有接口失败: "+err.Error())
		return
	}

	newCount := 0
	existingCount := 0
	items := make([]assetImportItem, 0, len(parsed.Services)+len(parsed.Endpoints))

	for i := range parsed.Services {
		if existingSvcs[parsed.Services[i].URL] {
			parsed.Services[i].Status = "existing"
			existingCount++
		} else {
			parsed.Services[i].Status = "new"
			newCount++
		}
		items = append(items, assetImportItem{
			Type:      "service",
			URL:       parsed.Services[i].URL,
			PageTitle: parsed.Services[i].PageTitle,
			Status:    parsed.Services[i].Status,
		})
	}

	for i := range parsed.Endpoints {
		key := db.EndpointLookupKey{URL: parsed.Endpoints[i].URL, Method: parsed.Endpoints[i].Method}
		if existingEps[key] {
			parsed.Endpoints[i].Status = "existing"
			existingCount++
		} else {
			parsed.Endpoints[i].Status = "new"
			newCount++
		}
		items = append(items, assetImportItem{
			Type:       "endpoint",
			Method:     parsed.Endpoints[i].Method,
			URL:        parsed.Endpoints[i].URL,
			Params:     parsed.Endpoints[i].Params,
			ParamCount: len(parsed.Endpoints[i].Params),
			Status:     parsed.Endpoints[i].Status,
		})
	}

	resp := assetImportResponse{
		DryRun:         in.dryRun,
		Committed:      false,
		DetectedFormat: parsed.DetectedFormat,
		DetectedLabel:  parsed.DetectedLabel,
		Filename:       filename,
		ServicesTotal:  len(parsed.Services),
		EndpointsTotal: len(parsed.Endpoints),
		TotalAssets:    len(items),
		NewCount:       newCount,
		ExistingCount:  existingCount,
		ErrorCount:     len(parsed.Errors),
		Truncated:      parsed.Truncated,
		TotalBeforeCap: parsed.TotalBeforeCap,
		Items:          items,
		Errors:         parsed.Errors,
	}
	if company != nil {
		cid := company.ID
		resp.CompanyID = &cid
		resp.CompanyName = company.Name
	}

	if in.dryRun {
		writeJSON(w, 200, resp)
		return
	}

	commitImportAssets(&resp, parsed, company, importCommitter{
		addCompanyScope:   cs.AddScopeInputsChecked,
		upsertHTTPService: as.UpsertHTTPService,
		upsertEndpoint:    as.UpsertEndpoint,
		getAssetsByIDs:    as.GetByIDs,
	})
	writeJSON(w, 200, resp)
}

type importCommitter struct {
	addCompanyScope   func(companyID int64, inputs []db.ScopeInput, reason string) (added, skipped, invalid int, validationErrors []string, err error)
	upsertHTTPService func(req db.UpsertHTTPServiceReq) (int64, error)
	upsertEndpoint    func(req db.UpsertEndpointReq) (int64, error)
	getAssetsByIDs    func(ids []int64) ([]*db.Asset, error)
}

func commitImportAssets(resp *assetImportResponse, parsed *ImportParseResult, company *db.Company, c importCommitter) {
	// Attach scope rules to selected company before upserting so newly imported
	// services and endpoints can be attributed via scope rules. Final record
	// attribution is verified after writes complete.
	if company != nil {
		scopeHosts := collectImportScopeHosts(parsed.Services, parsed.Endpoints)
		if len(scopeHosts) > 0 {
			inputs := make([]db.ScopeInput, 0, len(scopeHosts))
			for _, host := range scopeHosts {
				inputs = append(inputs, db.ScopeInput{Value: host})
			}
			added, skipped, invalid, validationErrors, err := c.addCompanyScope(company.ID, inputs, "import:"+parsed.DetectedFormat)
			switch {
			case err != nil:
				resp.CompanyScopeSaved = false
				resp.CompanyLinkError = err.Error()
				resp.Errors = append(resp.Errors, ImportError{
					Location: "企业关联(" + company.Name + ")",
					Message:  "关联企业范围失败: " + err.Error(),
				})
			case invalid > 0 || len(validationErrors) > 0:
				msg := strings.Join(validationErrors, "; ")
				if msg == "" {
					msg = fmt.Sprintf("%d 条企业范围规则无效", invalid)
				}
				resp.CompanyScopeSaved = added+skipped > 0
				resp.CompanyLinkError = msg
				resp.Errors = append(resp.Errors, ImportError{
					Location: "企业关联(" + company.Name + ")",
					Message:  "关联企业范围存在无效项: " + msg,
				})
			default:
				resp.CompanyScopeSaved = added+skipped > 0
			}
		}
	}

	writtenIDSet := make(map[int64]struct{}, len(parsed.Services)+len(parsed.Endpoints))
	writtenIDs := make([]int64, 0, len(parsed.Services)+len(parsed.Endpoints))
	recordWrittenID := func(id int64) {
		if id <= 0 {
			return
		}
		if _, ok := writtenIDSet[id]; ok {
			return
		}
		writtenIDSet[id] = struct{}{}
		writtenIDs = append(writtenIDs, id)
	}

	for _, sv := range parsed.Services {
		id, uerr := c.upsertHTTPService(db.UpsertHTTPServiceReq{
			URL:       sv.URL,
			PageTitle: sv.PageTitle,
		})
		if uerr != nil {
			resp.FailedServices++
			resp.Errors = append(resp.Errors, ImportError{
				Location: sv.URL,
				Message:  "写入服务失败: " + uerr.Error(),
			})
			continue
		}
		resp.ImportedServices++
		recordWrittenID(id)
	}

	for _, ep := range parsed.Endpoints {
		id, uerr := c.upsertEndpoint(db.UpsertEndpointReq{
			URL:    ep.URL,
			Method: ep.Method,
			Params: importParamsToMaps(ep.Params),
		})
		if uerr != nil {
			resp.FailedEndpoints++
			resp.Errors = append(resp.Errors, ImportError{
				Location: ep.Method + " " + ep.URL,
				Message:  "写入接口失败: " + uerr.Error(),
			})
			continue
		}
		resp.ImportedEndpoints++
		recordWrittenID(id)
	}

	importedTotal := resp.ImportedServices + resp.ImportedEndpoints
	if company != nil && importedTotal > 0 && len(writtenIDs) > 0 && c.getAssetsByIDs != nil {
		if assets, gerr := c.getAssetsByIDs(writtenIDs); gerr == nil {
			seen := make(map[int64]bool, len(writtenIDs))
			linkedCount := 0
			unchangedCount := 0
			for _, a := range assets {
				if a == nil || seen[a.ID] {
					continue
				}
				seen[a.ID] = true
				if a.CompanyID != nil && *a.CompanyID == company.ID {
					linkedCount++
				} else if a.CompanyID != nil && *a.CompanyID != company.ID {
					unchangedCount++
				}
			}
			resp.CompanyLinkedAssets = linkedCount
			resp.CompanyUnchangedAssets = unchangedCount
			resp.CompanyLinked = linkedCount > 0 && linkedCount == len(writtenIDs)
		}
	}

	failedWrites := resp.FailedServices + resp.FailedEndpoints
	companyLinkFailed := company != nil && resp.CompanyLinkError != ""

	switch {
	case importedTotal == 0:
		resp.Committed = false
		resp.CommitStatus = "failed"
	case failedWrites > 0 || companyLinkFailed:
		resp.Committed = false
		resp.CommitStatus = "partial"
	default:
		resp.Committed = true
		resp.CommitStatus = "success"
	}
	resp.ErrorCount = len(resp.Errors)
}

func decodeAssetImportInput(r *http.Request) (*assetImportInput, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(importMaxBytes); err != nil {
			return nil, err
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		in := &assetImportInput{
			format:    r.FormValue("format"),
			baseURL:   r.FormValue("base_url"),
			remoteURL: strings.TrimSpace(r.FormValue("url")),
			dryRun:    parseBoolForm(r.FormValue("dry_run")),
		}
		if cidStr := strings.TrimSpace(r.FormValue("company_id")); cidStr != "" {
			cid, err := strconv.ParseInt(cidStr, 10, 64)
			if err != nil || cid < 0 {
				return nil, fmt.Errorf("无效的 company_id: %s", cidStr)
			}
			in.companyID = cid
		}
		file, header, err := r.FormFile("file")
		if err == nil {
			defer file.Close()
			data, rerr := io.ReadAll(io.LimitReader(file, importMaxBytes+1))
			if rerr != nil {
				return nil, fmt.Errorf("读取上传文件失败: %w", rerr)
			}
			if len(data) > importMaxBytes {
				return nil, fmt.Errorf("上传文件超过 %d MB 大小限制", importMaxBytes>>20)
			}
			in.raw = data
			if header != nil {
				in.filename = header.Filename
			}
		} else if !errors.Is(err, http.ErrMissingFile) {
			return nil, fmt.Errorf("解析上传文件失败: %w", err)
		}
		if len(in.raw) == 0 && in.remoteURL == "" {
			if content := r.FormValue("content"); strings.TrimSpace(content) != "" {
				in.raw = []byte(content)
			} else {
				return nil, errors.New("请上传文件、粘贴文本内容或提供远程 URL")
			}
		}
		return in, nil
	}

	var body struct {
		Content   string `json:"content"`
		URL       string `json:"url"`
		Filename  string `json:"filename"`
		Format    string `json:"format"`
		BaseURL   string `json:"base_url"`
		CompanyID int64  `json:"company_id"`
		DryRun    bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	in := &assetImportInput{
		raw:       []byte(body.Content),
		filename:  strings.TrimSpace(body.Filename),
		remoteURL: strings.TrimSpace(body.URL),
		format:    body.Format,
		baseURL:   body.BaseURL,
		companyID: body.CompanyID,
		dryRun:    body.DryRun,
	}
	if len(in.raw) > importMaxBytes {
		return nil, fmt.Errorf("导入内容超过 %d MB 大小限制", importMaxBytes>>20)
	}
	if len(strings.TrimSpace(body.Content)) == 0 && in.remoteURL == "" {
		return nil, errors.New("请提供 content 文本内容或远程 url")
	}
	return in, nil
}

func parseBoolForm(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func importParamsToMaps(params []ImportParam) []map[string]any {
	if len(params) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(params))
	for _, p := range params {
		m := map[string]any{
			"location": p.Location,
			"name":     p.Name,
		}
		if p.Type != "" {
			m["type"] = p.Type
		}
		out = append(out, m)
	}
	return out
}

func collectImportScopeHosts(services []ImportService, endpoints []ImportEndpoint) []string {
	seen := make(map[string]struct{})
	var out []string
	addURL := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" {
			return
		}
		var scopeVal string
		if net.ParseIP(host) != nil {
			scopeVal = host
		} else {
			scopeVal = db.ResolveRootDomain(host)
		}
		if scopeVal == "" {
			return
		}
		if _, ok := seen[scopeVal]; ok {
			return
		}
		seen[scopeVal] = struct{}{}
		out = append(out, scopeVal)
	}
	for _, sv := range services {
		addURL(sv.URL)
	}
	for _, ep := range endpoints {
		addURL(ep.URL)
	}
	return out
}
