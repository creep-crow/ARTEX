package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

//go:fix inline
func intPtr(v int) *int { return new(v) }

func TestFindingsSARIFSchemaAndMapping(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	assets := map[int64]*db.Asset{
		10: {ID: 10, Type: "endpoint", Method: "POST", URL: "https://target.example.com/api/login"},
		20: {ID: 20, Type: "service", Domain: "api.target.example.com", Port: new(8443)},
	}
	fs := []*db.DBFinding{
		{
			ID:              101,
			VulnClass:       "SQL Injection",
			Name:            "登录接口 SQL 注入",
			Severity:        db.SeverityCritical,
			Status:          db.FindingConfirmed,
			Summary:         "username 参数存在布尔盲注",
			Evidence:        "POST /api/login username=admin' OR 1=1--",
			TaskDescription: "主站渗透测试",
			AssetIDs:        []int64{10},
			CreatedAt:       now.Add(-2 * time.Hour),
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:         501,
					SnapshotID: "snap-501",
					Role:       "proof",
					Note:       "触发 SQL 报错",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "POST",
						URL:    "https://target.example.com/api/login",
						Status: 500,
					},
				},
			},
		},
		{
			ID:        102,
			VulnClass: "SQL Injection",
			Name:      "搜索接口 SQL 注入",
			Severity:  db.SeverityMedium,
			Status:    db.FindingPending,
			Summary:   "q 参数存在注入",
			AssetIDs:  []int64{20},
			CreatedAt: now.Add(-1 * time.Hour),
		},
		{
			ID:        103,
			VulnClass: "XSS",
			Name:      "反射型 XSS",
			Severity:  db.SeverityHigh,
			Status:    db.FindingInProgress,
			Summary:   "未过滤输出",
			CreatedAt: now.Add(-30 * time.Minute),
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:   502,
					Role: "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET",
						URL:    "https://target.example.com/search?q=<script>",
						Status: 200,
					},
				},
			},
		},
		{
			ID:        104,
			VulnClass: "",
			Name:      "信息泄露",
			Severity:  db.SeverityLow,
			Status:    db.FindingResolved,
			Summary:   "暴露版本号",
			CreatedAt: now.Add(-10 * time.Minute),
		},
		{
			ID:        105,
			VulnClass: "Misc",
			Name:      "未知等级发现",
			Severity:  "custom-unknown",
			Status:    db.FindingIgnored,
			Summary:   "自定义等级测试",
			CreatedAt: now.Add(-5 * time.Minute),
		},
	}

	raw, err := FindingsSARIF(fs, assets, now, "v2.2.0")
	if err != nil {
		t.Fatalf("FindingsSARIF error: %v", err)
	}

	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name           string `json:"name"`
					Version        string `json:"version"`
					InformationURI string `json:"informationUri"`
					Rules          []struct {
						ID                   string `json:"id"`
						DefaultConfiguration struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful bool   `json:"executionSuccessful"`
				EndTimeUTC          string `json:"endTimeUtc"`
			} `json:"invocations"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if !strings.Contains(doc.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected $schema: %q", doc.Schema)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs len = %d, want 1", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "ARTEX" || run.Tool.Driver.Version != "v2.2.0" {
		t.Fatalf("unexpected driver: %+v", run.Tool.Driver)
	}
	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful || run.Invocations[0].EndTimeUTC != "2026-05-10T12:30:00Z" {
		t.Fatalf("unexpected invocations: %+v", run.Invocations)
	}

	// 5 findings across 4 distinct rules ("SQL Injection" deduplicated).
	if len(run.Tool.Driver.Rules) != 4 {
		t.Fatalf("rules len = %d, want 4", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 5 {
		t.Fatalf("results len = %d, want 5", len(run.Results))
	}

	// Verify sorted order (critical -> high -> medium -> low -> unknown) & severity mapping.
	wantLevels := []struct {
		id     string
		level  string
		secSev string
	}{
		{"101", "error", "9.0"},
		{"103", "error", "7.5"},
		{"102", "warning", "5.0"},
		{"104", "note", "3.0"},
		{"105", "note", "0.0"},
	}
	for i, w := range wantLevels {
		r := run.Results[i]
		if r.PartialFingerprints["artexFindingId"] != w.id {
			t.Fatalf("result[%d] id = %q, want %q", i, r.PartialFingerprints["artexFindingId"], w.id)
		}
		if r.Level != w.level {
			t.Fatalf("result[%d] level = %q, want %q", i, r.Level, w.level)
		}
		if got, _ := r.Properties["security-severity"].(string); got != w.secSev {
			t.Fatalf("result[%d] security-severity = %q, want %q", i, got, w.secSev)
		}
		if r.RuleIndex < 0 || r.RuleIndex >= len(run.Tool.Driver.Rules) {
			t.Fatalf("result[%d] ruleIndex out of range: %d", i, r.RuleIndex)
		}
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Fatalf("result[%d] ruleId %q != rule[%d].id %q", i, r.RuleID, r.RuleIndex, run.Tool.Driver.Rules[r.RuleIndex].ID)
		}
	}

	// Verify finding 101 metadata, asset URI, and traffic evidence.
	r0 := run.Results[0]
	if len(r0.Locations) != 1 || r0.Locations[0].PhysicalLocation == nil ||
		r0.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://target.example.com/api/login" {
		t.Fatalf("unexpected r0 locations: %+v", r0.Locations)
	}
	if r0.Properties["title"] != "登录接口 SQL 注入" || r0.Properties["status"] != db.FindingConfirmed ||
		r0.Properties["taskDescription"] != "主站渗透测试" || r0.Properties["createdAt"] != "2026-05-10T10:30:00Z" {
		t.Fatalf("unexpected r0 properties: %+v", r0.Properties)
	}
	trafficList, ok := r0.Properties["trafficEvidence"].([]any)
	if !ok || len(trafficList) != 1 {
		t.Fatalf("expected 1 trafficEvidence item, got %#v", r0.Properties["trafficEvidence"])
	}

	// Finding 103 has no asset IDs, so location falls back to traffic binding URL.
	r1 := run.Results[1]
	if len(r1.Locations) != 1 || r1.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://target.example.com/search?q=<script>" {
		t.Fatalf("expected traffic URL fallback location, got %+v", r1.Locations)
	}
}

func TestFindingsSARIFEmpty(t *testing.T) {
	raw, err := FindingsSARIF(nil, nil, time.Now(), "")
	if err != nil {
		t.Fatalf("FindingsSARIF empty error: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	// Ensure rules and results are [] rather than null.
	s := string(raw)
	if !strings.Contains(s, `"rules": []`) || !strings.Contains(s, `"results": []`) {
		t.Fatalf("expected empty JSON arrays for rules and results, got:\n%s", s)
	}
}

func TestFindingsHTMLSelfContainedAndXSSSafe(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	assets := map[int64]*db.Asset{
		1: {ID: 1, Type: "endpoint", Method: "GET", URL: `https://example.com/q?x=<script>alert("asset")</script>`},
	}
	fs := []*db.DBFinding{
		{
			ID:                    42,
			VulnClass:             `XSS <img src=x onerror=alert(1)>`,
			Name:                  `反射型 XSS <script>alert("name")</script>`,
			Severity:              db.SeverityHigh,
			Status:                db.FindingConfirmed,
			Summary:               `包含恶意脚本 <script>window.__xss=1</script> 与中文说明`,
			Evidence:              `<svg onload="alert(2)">payload</svg>`,
			TaskDescription:       `测试任务 <b>bold</b>`,
			AssetIDs:              []int64{1},
			EvidenceVersion:       2,
			ReportEvidenceVersion: 1,
			Report:                "## 复现步骤\n\n1. 发送恶意载荷 `<script>alert(3)</script>`\n2. 点击 [危险链接](javascript:alert(4)) 或 [参考](https://owasp.org)\n\n<script>alert(5)</script>\n\n| 参数 | 说明 |\n| --- | --- |\n| q | 存在 <b>XSS</b> |\n\n```http\nGET /?q=<script>alert(6)</script> HTTP/1.1\n```",
			CreatedAt:             now,
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:   7,
					Role: "proof",
					Note: `备注 <script>alert(7)</script>`,
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET",
						URL:    `https://example.com/?q=<script>alert(8)</script>`,
						Status: 200,
					},
				},
			},
		},
	}

	raw, err := FindingsHTML(fs, assets, now)
	if err != nil {
		t.Fatalf("FindingsHTML error: %v", err)
	}
	out := string(raw)

	// Must be self-contained HTML with embedded CSS and @media print.
	if !strings.Contains(out, "<!DOCTYPE html>") || !strings.Contains(out, "@media print") {
		t.Fatalf("missing HTML5 doctype or @media print CSS")
	}
	if strings.Contains(out, "<link ") || strings.Contains(out, "<script") {
		t.Fatalf("HTML report must not contain external <link> or unescaped <script> tags")
	}
	if strings.Contains(out, "javascript:alert") {
		t.Fatalf("HTML report must strip javascript: URLs from markdown links")
	}
	if strings.Contains(out, "<svg onload=") || strings.Contains(out, "<img src=x onerror=") {
		t.Fatalf("HTML report must escape raw HTML event handlers")
	}

	// Safe escaped text & CJK content & safe https link must be present.
	for _, want := range []string{
		"ARTEX 漏洞发现汇总报告",
		"严重等级分布",
		"漏洞索引",
		"包含恶意脚本 &lt;script&gt;window.__xss=1&lt;/script&gt; 与中文说明",
		"&lt;svg onload=&#34;alert(2)&#34;&gt;payload&lt;/svg&gt;",
		`<a href="https://owasp.org" rel="noopener noreferrer">参考</a>`,
		"提示：关联流量证据已变更，详细报告待更新。",
		"<td>q</td>",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected HTML output to contain %q", want)
		}
	}
}

func TestFindingsHTMLEmpty(t *testing.T) {
	raw, err := FindingsHTML(nil, nil, time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("FindingsHTML empty error: %v", err)
	}
	out := string(raw)
	if !strings.Contains(out, "无匹配的漏洞发现") {
		t.Fatalf("expected empty-state message in HTML report")
	}
}

func TestExportRedactsSensitiveURLParts(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)

	// Fictitious secret values that must never appear in plaintext in either
	// display text or structured SARIF/HTML export fields.
	secrets := []string{
		"fict_user",
		"fict_pass_999",
		"fict_access_tok_123",
		"fict_sig_456",
		"fict_frag_tok_abc",
		"fict_amz_sig_def",
		"fict_amz_cred_ghi",
		"fict_sess_jkl",
		"fict_bearer_user",
		"fict_api_key_789",
		"fict_sign_000",
	}

	assets := map[int64]*db.Asset{
		10: {
			ID:     10,
			Type:   "endpoint",
			Method: "GET",
			URL:    "https://fict_user:fict_pass_999@app.example.test/export?page=2&access_token=fict_access_tok_123&sig=fict_sig_456#access_token=fict_frag_tok_abc&tab=1",
		},
	}

	fs := []*db.DBFinding{
		{
			ID:        201,
			VulnClass: "Broken Access Control",
			Name:      "带凭据与令牌的资产导出测试",
			Severity:  db.SeverityCritical,
			Status:    db.FindingConfirmed,
			Summary:   "验证资产与流量 URL 脱敏",
			AssetIDs:  []int64{10},
			CreatedAt: now.Add(-1 * time.Hour),
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:         601,
					SnapshotID: "snap-601",
					Role:       "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET",
						URL:    "https://files.example.test/download?view=detail&X-Amz-Credential=fict_amz_cred_ghi&X-Amz-Signature=fict_amz_sig_def&session_id=fict_sess_jkl",
						Status: 200,
					},
				},
			},
		},
		{
			ID:        202,
			VulnClass: "SSRF",
			Name:      "无资产回退流量 URL 脱敏测试",
			Severity:  db.SeverityHigh,
			Status:    db.FindingPending,
			Summary:   "验证回退 location 的流量 URL 脱敏",
			CreatedAt: now.Add(-30 * time.Minute),
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:         602,
					SnapshotID: "snap-602",
					Role:       "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "POST",
						URL:    "https://fict_bearer_user@api.example.test/hook?id=42&api_key=fict_api_key_789&sign=fict_sign_000",
						Status: 200,
					},
				},
			},
		},
	}

	// 1. Verify SARIF output (both raw JSON and structured fields).
	sarifRaw, err := FindingsSARIF(fs, assets, now, "v2.2.0")
	if err != nil {
		t.Fatalf("FindingsSARIF error: %v", err)
	}
	sarifStr := string(sarifRaw)
	for _, secret := range secrets {
		if strings.Contains(sarifStr, secret) {
			t.Fatalf("SARIF export leaked plaintext secret %q", secret)
		}
	}

	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation *struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
					LogicalLocations []struct {
						Name string `json:"name"`
					} `json:"logicalLocations"`
				} `json:"locations"`
				Properties struct {
					Assets          []string `json:"assets"`
					TrafficEvidence []struct {
						URL string `json:"url"`
					} `json:"trafficEvidence"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifRaw, &doc); err != nil {
		t.Fatalf("SARIF unmarshal error: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF results count: %+v", doc.Runs)
	}

	wantAssetURL := "https://%5BREDACTED%5D@app.example.test/export?page=2&access_token=[REDACTED]&sig=[REDACTED]#access_token=%5BREDACTED%5D&tab=1"
	wantTraffic1URL := "https://files.example.test/download?view=detail&X-Amz-Credential=[REDACTED]&X-Amz-Signature=[REDACTED]&session_id=[REDACTED]"
	wantTraffic2URL := "https://%5BREDACTED%5D@api.example.test/hook?id=42&api_key=[REDACTED]&sign=[REDACTED]"

	r0 := doc.Runs[0].Results[0]
	if got := r0.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != wantAssetURL {
		t.Fatalf("SARIF r0 location URI = %q, want %q", got, wantAssetURL)
	}
	if got := r0.Locations[0].LogicalLocations[0].Name; got != "GET "+wantAssetURL {
		t.Fatalf("SARIF r0 logicalLocation name = %q, want %q", got, "GET "+wantAssetURL)
	}
	if len(r0.Properties.Assets) != 1 || r0.Properties.Assets[0] != wantAssetURL {
		t.Fatalf("SARIF r0 properties.assets = %#v, want [%q]", r0.Properties.Assets, wantAssetURL)
	}
	if len(r0.Properties.TrafficEvidence) != 1 || r0.Properties.TrafficEvidence[0].URL != wantTraffic1URL {
		t.Fatalf("SARIF r0 trafficEvidence[0].url = %#v, want %q", r0.Properties.TrafficEvidence, wantTraffic1URL)
	}

	r1 := doc.Runs[0].Results[1]
	if got := r1.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != wantTraffic2URL {
		t.Fatalf("SARIF r1 fallback location URI = %q, want %q", got, wantTraffic2URL)
	}
	if len(r1.Properties.TrafficEvidence) != 1 || r1.Properties.TrafficEvidence[0].URL != wantTraffic2URL {
		t.Fatalf("SARIF r1 trafficEvidence[0].url = %#v, want %q", r1.Properties.TrafficEvidence, wantTraffic2URL)
	}

	// 2. Verify HTML output (both raw HTML and rendered display text).
	htmlRaw, err := FindingsHTML(fs, assets, now)
	if err != nil {
		t.Fatalf("FindingsHTML error: %v", err)
	}
	htmlStr := string(htmlRaw)
	for _, secret := range secrets {
		if strings.Contains(htmlStr, secret) {
			t.Fatalf("HTML export leaked plaintext secret %q", secret)
		}
	}
	for _, want := range []string{
		"GET https://%5BREDACTED%5D@app.example.test/export?page=2&amp;access_token=[REDACTED]&amp;sig=[REDACTED]#access_token=%5BREDACTED%5D&amp;tab=1",
		"https://files.example.test/download?view=detail&amp;X-Amz-Credential=[REDACTED]&amp;X-Amz-Signature=[REDACTED]&amp;session_id=[REDACTED]",
		"https://%5BREDACTED%5D@api.example.test/hook?id=42&amp;api_key=[REDACTED]&amp;sign=[REDACTED]",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("HTML export missing expected redacted URL %q", want)
		}
	}

	// 3. Verify helper edge cases (password containing '@', SPA hash query, malformed URL fallback, non-sensitive params).
	if got := sanitizeExportURL("https://u:p@ss@host.example.test/a b?token=fict_tok&author=alice&keyword=go#/cb?id_token=fict_id"); got != "https://%5BREDACTED%5D@host.example.test/a%20b?token=[REDACTED]&author=alice&keyword=go#/cb?id_token=%5BREDACTED%5D" {
		t.Fatalf("sanitizeExportURL with @ in password = %q", got)
	}
	if got := sanitizeExportURL("https://u:p@ss@host.example.test:badport/path?token=fict_tok&author=alice#/cb?id_token=fict_id"); got != "https://[REDACTED]@host.example.test:badport/path?token=[REDACTED]&author=alice#/cb?id_token=[REDACTED]" {
		t.Fatalf("sanitizeExportURL malformed fallback = %q", got)
	}
}

func TestReportRenderersRedactSyntheticCredentials(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	secrets := []string{
		"synthetic_bearer_token_1234567890",
		"synthetic_session_value_abcdef",
		"synthetic_new_session_987654",
		"synthetic_query_token_777",
		"synthetic_api_key_888",
	}

	assets := map[int64]*db.Asset{
		1: {ID: 1, Type: "endpoint", Method: "POST", URL: "https://target.example.test/api?access_token=synthetic_query_token_777&page=1"},
	}
	f := &db.DBFinding{
		ID:              901,
		VulnClass:       "Auth Bypass",
		Name:            "Token Leakage",
		Severity:        db.SeverityHigh,
		Status:          db.FindingConfirmed,
		Summary:         "Leaked Authorization: Bearer synthetic_bearer_token_1234567890 and https://target.example.test/api?access_token=synthetic_query_token_777",
		Evidence:        "Authorization: Bearer synthetic_bearer_token_1234567890\nCookie: session=synthetic_session_value_abcdef\nSet-Cookie: session=synthetic_new_session_987654; HttpOnly\n{\"api_key\":\"synthetic_api_key_888\"}",
		Report:          "## Steps\n\nSend `Cookie: session=synthetic_session_value_abcdef` and `{\"api_key\":\"synthetic_api_key_888\"}`.",
		TaskDescription: "Audit https://target.example.test/?access_token=synthetic_query_token_777",
		AssetIDs:        []int64{1},
		CreatedAt:       now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   11,
				Role: "proof",
				Note: "Header Set-Cookie: session=synthetic_new_session_987654",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://target.example.test/api?access_token=synthetic_query_token_777",
					Status: 200,
				},
			},
		},
	}

	mdAll := FindingsMarkdown([]*db.DBFinding{f}, now)
	mdSingle := SingleFindingMarkdown(f, now)
	csvOut := string(FindingsCSV([]*db.DBFinding{f}))
	sarifRaw, err := FindingsSARIF([]*db.DBFinding{f}, assets, now, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	htmlRaw, err := FindingsHTML([]*db.DBFinding{f}, assets, now)
	if err != nil {
		t.Fatal(err)
	}
	nodePayload, _ := json.Marshal(map[string]any{
		"vulnclass": "Auth Bypass",
		"name":      "Token Leakage",
		"severity":  "high",
		"summary":   f.Summary,
		"evidence":  map[string]any{"poc": f.Evidence},
	})
	taskMD := Markdown(Input{
		Title:       "Task with https://target.example.test/?access_token=synthetic_query_token_777",
		Goal:        "Check {\"api_key\":\"synthetic_api_key_888\"}",
		GeneratedAt: now,
		AssetCounts: map[string]int{"endpoint": 1},
		Findings:    []*db.Node{{ID: 1, Payload: nodePayload}},
	})

	outputs := map[string]string{
		"md-single":   mdAll,
		"single-md":   mdSingle,
		"csv":         csvOut,
		"sarif":       string(sarifRaw),
		"html":        string(htmlRaw),
		"task-report": taskMD,
	}
	for name, out := range outputs {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked synthetic secret %q", name, secret)
			}
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s did not contain [REDACTED] placeholder", name)
		}
	}

	// Verify opt-out preserves raw content when explicitly requested.
	unredactedMD := FindingsMarkdownWithOptions([]*db.DBFinding{f}, now, ExportOptions{Redact: false})
	if !strings.Contains(unredactedMD, "synthetic_bearer_token_1234567890") {
		t.Fatalf("expected unredacted export to preserve raw token when Redact=false")
	}
}

func TestExportMixedNilFindings(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		nil,
		{
			ID:        301,
			VulnClass: "Info Disclosure",
			Name:      "低危信息泄露",
			Severity:  db.SeverityLow,
			Status:    db.FindingPending,
			CreatedAt: now.Add(-1 * time.Hour),
		},
		nil,
		{
			ID:        302,
			VulnClass: "RCE",
			Name:      "严重远程代码执行",
			Severity:  db.SeverityCritical,
			Status:    db.FindingConfirmed,
			CreatedAt: now.Add(-2 * time.Hour),
		},
		nil,
	}

	sarifRaw, err := FindingsSARIF(fs, nil, now, "v2.2.0")
	if err != nil {
		t.Fatalf("FindingsSARIF mixed nil error: %v", err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifRaw, &doc); err != nil {
		t.Fatalf("SARIF unmarshal error: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 SARIF results after filtering nils, got %+v", doc.Runs)
	}
	if doc.Runs[0].Results[0].PartialFingerprints["artexFindingId"] != "302" ||
		doc.Runs[0].Results[1].PartialFingerprints["artexFindingId"] != "301" {
		t.Fatalf("unexpected SARIF sort order: %+v", doc.Runs[0].Results)
	}

	htmlRaw, err := FindingsHTML(fs, nil, now)
	if err != nil {
		t.Fatalf("FindingsHTML mixed nil error: %v", err)
	}
	htmlStr := string(htmlRaw)
	if !strings.Contains(htmlStr, "发现总数：<strong>2</strong> 个") {
		t.Fatalf("HTML report expected total count 2 after filtering nils")
	}
	idxCrit := strings.Index(htmlStr, `id="finding-302"`)
	idxLow := strings.Index(htmlStr, `id="finding-301"`)
	if idxCrit < 0 || idxLow < 0 || idxCrit >= idxLow {
		t.Fatalf("expected critical finding #302 before low finding #301 in HTML output (crit=%d, low=%d)", idxCrit, idxLow)
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"normal text", "normal text"},
		{"SQL 注入", "SQL 注入"},
		{"=1+1", "'=1+1"},
		{"+2+2", "'+2+2"},
		{"-3+3", "'-3+3"},
		{"@SUM(1,2)", "'@SUM(1,2)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
		{" =1+1", "' =1+1"},
		{"  =cmd|'/C calc'!A0", "'  =cmd|'/C calc'!A0"},
		{"\n+1+1", "'\n+1+1"},
		{"  - item", "'  - item"},
		{"   benign", "   benign"},
	}
	for _, tc := range cases {
		if got := sanitizeCSVCell(tc.in); got != tc.want {
			t.Errorf("sanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFindingsCSVFormulaNeutralization(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	findings := []*db.DBFinding{
		{
			ID:              1,
			Name:            "=1+1",
			VulnClass:       "+2+2",
			Severity:        "=high",
			Status:          "+confirmed",
			TaskDescription: "-3+3",
			Summary:         "@SUM(1,2)",
			CreatedAt:       now,
		},
		{
			ID:              2,
			Name:            " =1+1",
			VulnClass:       "\t=1+1",
			Severity:        db.SeverityLow,
			Status:          db.FindingPending,
			TaskDescription: "scan task",
			Summary:         "\r=1+1",
			CreatedAt:       now.Add(-1 * time.Minute),
		},
		{
			ID:              3,
			Name:            "SQL Injection",
			VulnClass:       "Injection",
			Severity:        db.SeverityCritical,
			Status:          db.FindingConfirmed,
			TaskDescription: "主站渗透测试",
			Summary:         "  benign summary  ",
			CreatedAt:       now.Add(-2 * time.Minute),
		},
		{
			ID:              4,
			Name:            "",
			VulnClass:       "\r+cmd",
			Severity:        "",
			Status:          "",
			TaskDescription: "\t@calc",
			Summary:         "  - item",
			CreatedAt:       now.Add(-3 * time.Minute),
		},
	}

	raw := FindingsCSVWithOptions(findings, DefaultExportOptions())
	bom := []byte{0xEF, 0xBB, 0xBF}
	if !bytes.HasPrefix(raw, bom) {
		t.Fatalf("expected UTF-8 BOM prefix")
	}

	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, bom))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse error: %v", err)
	}
	if len(records) != 5 {
		t.Fatalf("expected 5 CSV rows (header + 4 findings), got %d", len(records))
	}

	// Findings are sorted by severityRank then CreatedAt desc:
	// ID 3 (critical) -> ID 2 (low) -> ID 1 (unknown "=high", newer) -> ID 4 (empty "", older)
	wantRows := []struct {
		id, name, vulnClass, sev, status, task, summary string
	}{
		{"3", "SQL Injection", "Injection", "critical", "confirmed", "主站渗透测试", "benign summary"},
		{"2", "' =1+1", "'\t=1+1", "low", "pending", "scan task", "'=1+1"},
		{"1", "'=1+1", "'+2+2", "'=high", "'+confirmed", "'-3+3", "'@SUM(1,2)"},
		{"4", "'\r+cmd", "'\r+cmd", "info", "pending", "'\t@calc", "'- item"},
	}

	for i, want := range wantRows {
		row := records[i+1]
		if row[0] != want.id {
			t.Errorf("row %d ID = %q, want %q", i+1, row[0], want.id)
		}
		if row[1] != want.name {
			t.Errorf("row %d Name = %q, want %q", i+1, row[1], want.name)
		}
		if row[2] != want.vulnClass {
			t.Errorf("row %d VulnClass = %q, want %q", i+1, row[2], want.vulnClass)
		}
		if row[3] != want.sev {
			t.Errorf("row %d Severity = %q, want %q", i+1, row[3], want.sev)
		}
		if row[4] != want.status {
			t.Errorf("row %d Status = %q, want %q", i+1, row[4], want.status)
		}
		if row[5] != want.task {
			t.Errorf("row %d TaskDescription = %q, want %q", i+1, row[5], want.task)
		}
		if row[7] != want.summary {
			t.Errorf("row %d Summary = %q, want %q", i+1, row[7], want.summary)
		}
	}
}
