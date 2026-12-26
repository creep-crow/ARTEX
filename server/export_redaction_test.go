package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func seedSyntheticFlow(t *testing.T, s *Server, id, method, rawURL, contentType, reqHead, respHead string, reqBody, respBody []byte) {
	t.Helper()
	_, err := s.m.traffic.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'target.example.test',?,?,?,200,?,?,?,'')`,
		id, method, rawURL, rawURL, contentType, len(reqBody), len(respBody),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, respHead, reqBody, respBody,
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAllFindingExportFormatsAndReportRedactSyntheticSecrets(t *testing.T) {
	s, baseFinding, req := trafficEvidenceServer(t)
	findingRow, err := s.m.pg.GetFinding(baseFinding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*findingRow.TaskID)
	if err != nil {
		t.Fatal(err)
	}

	secrets := []string{
		"synthetic_bearer_token_1234567890",
		"synthetic_session_value_abcdef",
		"synthetic_new_session_987654",
		"synthetic_query_token_424242",
		"synthetic_api_key_555555",
		"synthetic_resp_api_key_666666",
		"synthetic_oversized_secret_777777",
	}

	// Flow 1: JSON request/response with synthetic headers, cookies, query token, and JSON api_key.
	flow1URL := "https://target.example.test/api/v1/profile?access_token=synthetic_query_token_424242&page=1"
	flow1ReqHead := strings.Join([]string{
		"POST /api/v1/profile?access_token=synthetic_query_token_424242&page=1 HTTP/1.1",
		"Host: target.example.test",
		"Authorization: Bearer synthetic_bearer_token_1234567890",
		"Cookie: session=synthetic_session_value_abcdef",
		"Content-Type: application/json",
	}, "\r\n")
	flow1RespHead := strings.Join([]string{
		"HTTP/1.1 200 OK",
		"Content-Type: application/json",
		"Set-Cookie: session=synthetic_new_session_987654; Path=/; HttpOnly",
	}, "\r\n")
	flow1ReqBody := []byte(`{"api_key":"synthetic_api_key_555555","user":"alice"}`)
	flow1RespBody := []byte(`{"status":"ok","api_key":"synthetic_resp_api_key_666666"}`)
	seedSyntheticFlow(t, s, "flow-json-1", "POST", flow1URL, "application/json", flow1ReqHead, flow1RespHead, flow1ReqBody, flow1RespBody)

	// Flow 2: Binary PNG response + oversized (>4 MiB) request body.
	oversizedReq := append(bytes.Repeat([]byte("A"), int(traffic.MaxRedactBodyBytes)+128), []byte("synthetic_oversized_secret_777777")...)
	binaryPNG := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	flow2ReqHead := "POST /api/v1/upload HTTP/1.1\r\nHost: target.example.test\r\nContent-Type: text/plain"
	flow2RespHead := "HTTP/1.1 200 OK\r\nContent-Type: image/png"
	seedSyntheticFlow(t, s, "flow-bin-over-2", "POST", "https://target.example.test/api/v1/upload", "image/png", flow2ReqHead, flow2RespHead, oversizedReq, binaryPNG)

	rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Worker:        "test",
		VulnClass:     "Credential Exposure",
		Name:          "Synthetic Secret Exposure",
		Severity:      db.SeverityCritical,
		Summary:       "Bearer synthetic_bearer_token_1234567890 on https://target.example.test/api/v1/profile?access_token=synthetic_query_token_424242",
		Evidence:      "Authorization: Bearer synthetic_bearer_token_1234567890\nCookie: session=synthetic_session_value_abcdef\nSet-Cookie: session=synthetic_new_session_987654; HttpOnly\n{\"api_key\":\"synthetic_api_key_555555\"}",
	}, []db.TrafficRef{
		{TrafficID: "flow-json-1", Role: "proof", Note: "Cookie: session=synthetic_session_value_abcdef"},
		{TrafficID: "flow-bin-over-2", Role: "supporting", Note: "binary and oversized bodies"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET report=$1 WHERE id=$2`,
		"## Details\n\nSend `Authorization: Bearer synthetic_bearer_token_1234567890` and `{\"api_key\":\"synthetic_api_key_555555\"}`.",
		rec.FindingID,
	); err != nil {
		t.Fatal(err)
	}

	// 1. Check all text-based finding export formats: md-single, csv, json, sarif, html.
	for _, format := range []string{"md-single", "csv", "json", "sarif", "html"} {
		w := req(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?format=%s&scope=selected&ids=%d", format, rec.FindingID), "")
		if w.Code != http.StatusOK {
			t.Fatalf("export %s status=%d body=%s", format, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("export %s Cache-Control=%q, want no-store", format, got)
		}
		if got := w.Header().Get(HeaderArtexRedacted); got != "true" {
			t.Fatalf("export %s %s=%q, want true", format, HeaderArtexRedacted, got)
		}
		body := w.Body.String()
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("export %s leaked synthetic secret %q", format, secret)
			}
		}
		if !strings.Contains(body, traffic.RedactedPlaceholder) {
			t.Errorf("export %s missing %s placeholder", format, traffic.RedactedPlaceholder)
		}
	}

	// 2. Check md-zip bundle: manifest.json, .md, .http, .bin, plus binary/oversized omission.
	w := req(http.MethodGet, fmt.Sprintf("/api/exploration/findings/export?format=md-zip&scope=selected&ids=%d", rec.FindingID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("export md-zip status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("export md-zip Cache-Control=%q, want no-store", got)
	}
	if got := w.Header().Get(HeaderArtexRedacted); got != "true" {
		t.Fatalf("export md-zip %s=%q, want true", HeaderArtexRedacted, got)
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("md-zip invalid zip: %v", err)
	}
	sawManifest := 0
	sawOversizedOmit := false
	sawBinaryOmit := false
	for _, entry := range zr.File {
		rc, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		content := string(raw)
		for _, secret := range secrets {
			if strings.Contains(content, secret) {
				t.Errorf("md-zip entry %s leaked synthetic secret %q", entry.Name, secret)
			}
		}
		if bytes.Contains(raw, binaryPNG) {
			t.Errorf("md-zip entry %s leaked raw binary PNG payload", entry.Name)
		}
		if strings.HasSuffix(entry.Name, "manifest.json") {
			sawManifest++
			var mf findingZipManifest
			if err := json.Unmarshal(raw, &mf); err != nil {
				t.Fatalf("md-zip %s invalid json: %v", entry.Name, err)
			}
			if !mf.Redacted {
				t.Errorf("md-zip %s redacted=false, want true", entry.Name)
			}
			if mf.RequestBodyOmitted && strings.Contains(mf.RequestBodyOmitReason, "limit") {
				sawOversizedOmit = true
			}
			if mf.ResponseBodyOmitted && strings.Contains(mf.ResponseBodyOmitReason, traffic.BinaryOmitReason) {
				sawBinaryOmit = true
			}
		}
	}
	if sawManifest != 2 {
		t.Fatalf("md-zip manifest count=%d, want 2", sawManifest)
	}
	if !sawOversizedOmit {
		t.Fatalf("md-zip did not record oversized (>4 MiB) request body omission")
	}
	if !sawBinaryOmit {
		t.Fatalf("md-zip did not record binary response body omission")
	}

	// 3. Check GET /api/report masks finding summaries and PoC evidence.
	w = req(http.MethodGet, fmt.Sprintf("/api/report?task=%d", task.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/report status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET /api/report Cache-Control=%q, want no-store", got)
	}
	if got := w.Header().Get(HeaderArtexRedacted); got != "true" {
		t.Fatalf("GET /api/report %s=%q, want true", HeaderArtexRedacted, got)
	}
	reportBody := w.Body.String()
	for _, secret := range secrets {
		if strings.Contains(reportBody, secret) {
			t.Errorf("GET /api/report leaked synthetic secret %q", secret)
		}
	}
	if !strings.Contains(reportBody, traffic.RedactedPlaceholder) {
		t.Errorf("GET /api/report missing %s placeholder", traffic.RedactedPlaceholder)
	}
}

func TestExportRedactionAdminOptOutAndAudit(t *testing.T) {
	s, baseFinding, req := trafficEvidenceServer(t)
	findingRow, err := s.m.pg.GetFinding(baseFinding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*findingRow.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Worker:        "test",
		VulnClass:     "Auth",
		Name:          "Opt-Out Test",
		Severity:      db.SeverityHigh,
		Summary:       "Authorization: Bearer synthetic_bearer_token_1234567890",
		Evidence:      `{"api_key":"synthetic_api_key_999999"}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	exportURL := fmt.Sprintf("/api/exploration/findings/export?format=md-single&scope=selected&ids=%d", rec.FindingID)
	reportURL := fmt.Sprintf("/api/report?task=%d", task.ID)

	// 1. Server opt-out disabled by default -> HTTP 403.
	if s.allowUnredactedExports {
		t.Fatal("expected allowUnredactedExports=false by default")
	}
	w := req(http.MethodGet, exportURL+"&redaction=off&reason=incident+review", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("opt-out while disabled status=%d, want 403", w.Code)
	}
	w = req(http.MethodGet, reportURL+"&redaction=off&reason=incident+review", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("report opt-out while disabled status=%d, want 403", w.Code)
	}

	// 2. Enable server opt-out, but omit audit reason -> HTTP 403.
	s.allowUnredactedExports = true
	w = req(http.MethodGet, exportURL+"&redaction=off", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("opt-out without reason status=%d, want 403", w.Code)
	}

	// 3. Direct handler call without valid admin JWT -> HTTP 403.
	directReq := httptest.NewRequest(http.MethodGet, exportURL+"&redaction=off&reason=incident+review", nil)
	directRec := httptest.NewRecorder()
	s.findingsExport(directRec, directReq)
	if directRec.Code != http.StatusForbidden {
		t.Fatalf("opt-out without valid admin JWT status=%d, want 403", directRec.Code)
	}

	// 4. Authorized admin opt-out with reason -> HTTP 200, X-Artex-Redacted: false, raw payload, durable audit log.
	reason := "INC-4242 internal review Authorization: Bearer synthetic_reason_secret_888888"
	w = req(http.MethodGet, exportURL+"&redaction=off&reason="+url.QueryEscape(reason), "")
	if w.Code != http.StatusOK {
		t.Fatalf("authorized opt-out status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("authorized opt-out Cache-Control=%q, want no-store", got)
	}
	if got := w.Header().Get(HeaderArtexRedacted); got != "false" {
		t.Fatalf("authorized opt-out %s=%q, want false", HeaderArtexRedacted, got)
	}
	if !strings.Contains(w.Body.String(), "synthetic_bearer_token_1234567890") {
		t.Fatalf("authorized opt-out did not return raw payload")
	}

	// Verify durable audit record on disk.
	auditRaw, err := os.ReadFile(s.exportAuditLogPath())
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(auditRaw), "synthetic_bearer_token_1234567890") ||
		strings.Contains(string(auditRaw), "synthetic_api_key_999999") ||
		strings.Contains(string(auditRaw), "synthetic_reason_secret_888888") {
		t.Fatalf("audit log leaked secret values: %s", string(auditRaw))
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(lines))
	}
	var entry ExportRedactionAuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if strings.TrimSpace(entry.Actor) == "" || strings.EqualFold(entry.Actor, "ARTEX") || entry.Operation != "findings_export" || entry.Format != "md-single" ||
		entry.Scope != "selected" || entry.Redacted || entry.Timestamp == "" || !strings.Contains(entry.Reason, "INC-4242") {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
	if len(entry.FindingIDs) != 1 || entry.FindingIDs[0] != rec.FindingID {
		t.Fatalf("unexpected audit finding_ids: %+v", entry.FindingIDs)
	}

	// 5. Authorized task archive opt-out vs forbidden opt-out.
	if err := s.m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	s.allowUnredactedExports = false
	w = req(http.MethodPost, fmt.Sprintf("/api/tasks/%d/archive", task.ID), `{"redaction":"off","reason":"forensics"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("archive opt-out while disabled status=%d, want 403", w.Code)
	}
	s.allowUnredactedExports = true
	w = req(http.MethodPost, fmt.Sprintf("/api/tasks/%d/archive", task.ID), `{"redaction":"off"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("archive opt-out without reason status=%d, want 403", w.Code)
	}
	w = req(http.MethodPost, fmt.Sprintf("/api/tasks/%d/archive", task.ID), `{"redaction":"off","reason":"lossless restore required"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("authorized archive opt-out status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(HeaderArtexRedacted); got != "false" {
		t.Fatalf("authorized archive opt-out %s=%q, want false", HeaderArtexRedacted, got)
	}
	var queued struct {
		Redacted        *bool  `json:"redacted"`
		RedactionStatus string `json:"redaction_status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.Redacted == nil || *queued.Redacted || queued.RedactionStatus != db.TaskArchiveRedactionUnredacted {
		t.Fatalf("expected queued archive redacted=false/unredacted on authorized opt-out, got %+v", queued)
	}
}

func TestTaskArchiveAuditReasonRedactedInBothJSONLAndDB(t *testing.T) {
	s, baseFinding, req := trafficEvidenceServer(t)
	findingRow, err := s.m.pg.GetFinding(baseFinding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task1, err := s.m.pg.GetTask(*findingRow.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	task2, err := s.m.pg.CreateTask("synthetic batch task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task3, err := s.m.pg.CreateTask("synthetic default task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{task2.ID, task3.ID} {
			_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id)
			_ = s.m.pg.DeleteTask(id)
		}
	})
	for _, id := range []int64{task1.ID, task2.ID, task3.ID} {
		if err := s.m.pg.SetPaused(id, true); err != nil {
			t.Fatal(err)
		}
	}

	s.allowUnredactedExports = true

	singleSecret := "synthetic_single_archive_reason_token_111111"
	batchSecret := "synthetic_batch_archive_reason_key_222222"
	defaultSecret := "synthetic_default_archive_reason_cookie_333333"

	// 1. Single archive path with redaction=off and synthetic sensitive marker in reason.
	singleReason := fmt.Sprintf("INC-SINGLE Authorization: Bearer %s", singleSecret)
	singleBody, _ := json.Marshal(map[string]any{
		"redaction": "off",
		"reason":    singleReason,
	})
	w := req(http.MethodPost, fmt.Sprintf("/api/tasks/%d/archive", task1.ID), string(singleBody))
	if w.Code != http.StatusAccepted {
		t.Fatalf("single archive opt-out status=%d body=%s", w.Code, w.Body.String())
	}
	var singleArchive db.TaskArchive
	if err := json.Unmarshal(w.Body.Bytes(), &singleArchive); err != nil {
		t.Fatal(err)
	}

	// 2. Batch archive path with redaction=off and synthetic sensitive marker in reason.
	batchReason := fmt.Sprintf("INC-BATCH api_key=%s", batchSecret)
	batchBody, _ := json.Marshal(map[string]any{
		"task_ids":  []string{fmt.Sprintf("%d", task2.ID)},
		"redaction": "off",
		"reason":    batchReason,
	})
	w = req(http.MethodPost, "/api/tasks/archive/batch", string(batchBody))
	if w.Code != http.StatusAccepted {
		t.Fatalf("batch archive opt-out status=%d body=%s", w.Code, w.Body.String())
	}
	var batchResp struct {
		Items []archiveBatchItem `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if len(batchResp.Items) != 1 || !batchResp.Items[0].OK {
		t.Fatalf("unexpected batch archive response: %+v", batchResp)
	}
	batchArchiveID := batchResp.Items[0].Archive

	// 3. Default redacted archive path with synthetic sensitive marker in reason (DB audit only).
	defaultReason := fmt.Sprintf("INC-DEFAULT Cookie: session=%s", defaultSecret)
	defaultBody, _ := json.Marshal(map[string]any{
		"reason": defaultReason,
	})
	w = req(http.MethodPost, fmt.Sprintf("/api/tasks/%d/archive", task3.ID), string(defaultBody))
	if w.Code != http.StatusAccepted {
		t.Fatalf("default archive status=%d body=%s", w.Code, w.Body.String())
	}
	var defaultArchive db.TaskArchive
	if err := json.Unmarshal(w.Body.Bytes(), &defaultArchive); err != nil {
		t.Fatal(err)
	}

	// Check JSONL audit log: neither singleSecret nor batchSecret nor defaultSecret may appear.
	auditRaw, err := os.ReadFile(s.exportAuditLogPath())
	if err != nil {
		t.Fatalf("read JSONL audit log: %v", err)
	}
	jsonlText := string(auditRaw)
	for _, secret := range []string{singleSecret, batchSecret, defaultSecret} {
		if strings.Contains(jsonlText, secret) {
			t.Fatalf("JSONL audit log leaked raw secret %q: %s", secret, jsonlText)
		}
	}
	if !strings.Contains(jsonlText, "INC-SINGLE") || !strings.Contains(jsonlText, "INC-BATCH") || !strings.Contains(jsonlText, traffic.RedactedPlaceholder) {
		t.Fatalf("JSONL audit log missing expected sanitized entries: %s", jsonlText)
	}

	// Check PostgreSQL governance_audit_events for all three archives.
	for _, tc := range []struct {
		name      string
		archiveID int64
		marker    string
		secret    string
	}{
		{"single-unredacted", singleArchive.ID, "INC-SINGLE", singleSecret},
		{"batch-unredacted", batchArchiveID, "INC-BATCH", batchSecret},
		{"single-default", defaultArchive.ID, "INC-DEFAULT", defaultSecret},
	} {
		events, _, err := s.m.pg.ListGovernanceAuditEvents(context.Background(), 1, 20, db.GovernanceAuditFilter{
			ResourceType: "task_archive",
			ResourceID:   fmt.Sprintf("%d", tc.archiveID),
			Action:       "archive.queued",
		})
		if err != nil {
			t.Fatalf("%s: list governance audit events: %v", tc.name, err)
		}
		if len(events) == 0 {
			t.Fatalf("%s: expected governance_audit_events entry for archive %d", tc.name, tc.archiveID)
		}
		gotReason := events[0].Reason
		if strings.Contains(gotReason, tc.secret) {
			t.Fatalf("%s: DB governance audit leaked raw secret %q in reason=%q", tc.name, tc.secret, gotReason)
		}
		if !strings.Contains(gotReason, tc.marker) || !strings.Contains(gotReason, traffic.RedactedPlaceholder) {
			t.Fatalf("%s: DB governance audit reason missing sanitized marker/placeholder: %q", tc.name, gotReason)
		}
	}
}

func TestExportRedactionRejectsNonAdminAndMissingRole(t *testing.T) {
	s, baseFinding, _ := trafficEvidenceServer(t)
	findingRow, err := s.m.pg.GetFinding(baseFinding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*findingRow.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}

	secret := "synthetic_role_check_bearer_999888"
	rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Worker:        "test",
		VulnClass:     "Auth",
		Name:          "Role Check Test",
		Severity:      db.SeverityHigh,
		Summary:       "Authorization: Bearer " + secret,
		Evidence:      "Authorization: Bearer " + secret,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	s.allowUnredactedExports = true

	operatorToken, operatorUser := testAuthToken(t, s, db.RoleOperator)
	reviewerToken, reviewerUser := testAuthToken(t, s, db.RoleReviewer)
	now := time.Now()
	missingRoleToken := syntheticTestJWT(t, map[string]any{
		"jti": "ses-missing-role",
		"sub": "usr-missing-role",
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	legacyNoRoleToken := syntheticTestJWT(t, map[string]any{
		"sub": "legacy-no-role",
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	adminToken, adminUser := testAuthToken(t, s, db.RoleAdmin)

	doReq := func(tok, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	exportURL := fmt.Sprintf("/api/exploration/findings/export?format=md-single&scope=selected&ids=%d", rec.FindingID)
	reportURL := fmt.Sprintf("/api/report?task=%d", task.ID)
	archiveURL := fmt.Sprintf("/api/tasks/%d/archive", task.ID)
	batchArchiveURL := "/api/tasks/archive/batch"

	// 1. Authenticated non-admin users (operator, reviewer) must fail closed with 403
	// across export, report, single archive, and batch archive when requesting redaction=off,
	// while still receiving redacted default exports.
	for _, tc := range []struct {
		name  string
		token string
		user  *db.User
	}{
		{"non-admin-operator", operatorToken, operatorUser},
		{"non-admin-reviewer", reviewerToken, reviewerUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ep := range []struct {
				method string
				url    string
				body   string
			}{
				{http.MethodGet, exportURL + "&redaction=off&reason=incident+review", ""},
				{http.MethodGet, reportURL + "&redaction=off&reason=incident+review", ""},
				{http.MethodPost, archiveURL, `{"redaction":"off","reason":"incident review"}`},
				{http.MethodPost, batchArchiveURL, fmt.Sprintf(`{"task_ids":["%d"],"redaction":"off","reason":"incident review"}`, task.ID)},
			} {
				w := doReq(tc.token, ep.method, ep.url, ep.body)
				if w.Code != http.StatusForbidden {
					t.Fatalf("%s %s status=%d, want 403 (body=%s)", ep.method, ep.url, w.Code, w.Body.String())
				}
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("%s %s leaked raw secret in 403 response", ep.method, ep.url)
				}
			}

			// Default requests without redaction=off stay redacted.
			w := doReq(tc.token, http.MethodGet, exportURL, "")
			if w.Code != http.StatusOK {
				t.Fatalf("default export status=%d body=%s", w.Code, w.Body.String())
			}
			if got := w.Header().Get(HeaderArtexRedacted); got != "true" {
				t.Fatalf("default export %s=%q, want true", HeaderArtexRedacted, got)
			}
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("default export leaked raw secret for %s", tc.name)
			}
			if !strings.Contains(w.Body.String(), traffic.RedactedPlaceholder) {
				t.Fatalf("default export missing redaction placeholder for %s", tc.name)
			}
		})
	}

	// 2. Tokens missing a role claim must fail closed both at the HTTP auth layer
	// (401) and at the direct admin verification / resolveExportRedaction layer (403).
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"missing-role-session-claim", missingRoleToken},
		{"missing-role-legacy-claim", legacyNoRoleToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probeReq := httptest.NewRequest(http.MethodGet, exportURL, nil)
			probeReq.Header.Set("Authorization", "Bearer "+tc.token)
			if _, ok := s.verifyAdminActor(probeReq); ok {
				t.Fatalf("verifyAdminActor unexpectedly accepted %s", tc.name)
			}
			for _, ep := range []struct {
				method string
				url    string
				body   string
			}{
				{http.MethodGet, exportURL + "&redaction=off&reason=incident+review", ""},
				{http.MethodGet, reportURL + "&redaction=off&reason=incident+review", ""},
				{http.MethodPost, archiveURL, `{"redaction":"off","reason":"incident review"}`},
				{http.MethodPost, batchArchiveURL, fmt.Sprintf(`{"task_ids":["%d"],"redaction":"off","reason":"incident review"}`, task.ID)},
			} {
				w := doReq(tc.token, ep.method, ep.url, ep.body)
				if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
					t.Fatalf("%s %s status=%d, want 401 or 403 (body=%s)", ep.method, ep.url, w.Code, w.Body.String())
				}
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("%s %s leaked raw secret", ep.method, ep.url)
				}
			}

			// Direct resolveExportRedaction check (bypassing requireAuth middleware) must fail closed with 403.
			directReq := httptest.NewRequest(http.MethodGet, exportURL+"&redaction=off&reason=incident+review", nil)
			directReq.Header.Set("Authorization", "Bearer "+tc.token)
			if _, status, _ := s.resolveExportRedaction(directReq, "off", "incident review"); status != http.StatusForbidden {
				t.Fatalf("direct resolveExportRedaction(%s) status=%d, want 403", tc.name, status)
			}
		})
	}

	// Direct resolveExportRedaction check with context Actor missing role or carrying non-admin role must fail closed with 403.
	for _, tc := range []struct {
		name  string
		actor Actor
	}{
		{"context-actor-missing-role", Actor{ID: "usr-no-role", Email: "norole@example.invalid", Role: ""}},
		{"context-actor-operator", Actor{ID: operatorUser.ID, Email: operatorUser.Email, Role: db.RoleOperator}},
		{"context-actor-reviewer", Actor{ID: reviewerUser.ID, Email: reviewerUser.Email, Role: db.RoleReviewer}},
	} {
		directReq := httptest.NewRequest(http.MethodGet, exportURL+"&redaction=off&reason=incident+review", nil)
		directReq = directReq.WithContext(withActor(directReq.Context(), tc.actor))
		if _, status, _ := s.resolveExportRedaction(directReq, "off", "incident review"); status != http.StatusForbidden {
			t.Fatalf("resolveExportRedaction(%s) status=%d, want 403", tc.name, status)
		}
	}

	// Ensure no unredacted audit log was created by rejected non-admin/missing-role requests.
	if _, err := os.Stat(s.exportAuditLogPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no unredacted audit log after rejected non-admin/missing-role attempts, got err=%v", err)
	}

	// Verified admin session (role="admin") is permitted to opt out with reason, and records verified admin identity.
	w := doReq(adminToken, http.MethodGet, exportURL+"&redaction=off&reason=authorized+admin+review", "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin opt-out status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get(HeaderArtexRedacted); got != "false" {
		t.Fatalf("admin opt-out %s=%q, want false", HeaderArtexRedacted, got)
	}
	if !strings.Contains(w.Body.String(), secret) {
		t.Fatalf("admin opt-out did not return raw secret")
	}
	auditRaw, err := os.ReadFile(s.exportAuditLogPath())
	if err != nil {
		t.Fatalf("read audit log after admin opt-out: %v", err)
	}
	if !strings.Contains(string(auditRaw), adminUser.Email) {
		t.Fatalf("expected audit log to attribute admin %q, got: %s", adminUser.Email, string(auditRaw))
	}
}

func TestExportAuditLogIsolatedFromWorkspace(t *testing.T) {
	for _, tc := range []struct {
		name              string
		configureExplicit bool
	}{
		{"default_derived_sibling_dir", false},
		{"explicit_isolated_audit_dir", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			s := &Server{
				m: &Manager{dir: workDir},
			}
			if tc.configureExplicit {
				auditDir := t.TempDir()
				if err := s.SetAuditDir(auditDir); err != nil {
					t.Fatalf("SetAuditDir(%s): %v", auditDir, err)
				}
			}

			opTok, _ := testAuthToken(t, s, db.RoleOperator)
			adminDec := exportRedactionDecision{
				Redacted: false,
				Actor:    "admin@example.invalid",
				Reason:   "INC-ISO-1001 isolated audit verification",
			}
			auditReq := exportRedactionRequest{
				Operation:  "findings_export",
				Format:     "md-single",
				Scope:      "selected",
				FindingIDs: []int64{42},
			}

			if err := s.recordUnredactedAudit(nil, adminDec, auditReq); err != nil {
				t.Fatalf("initial recordUnredactedAudit failed: %v", err)
			}

			auditPath := s.exportAuditLogPath()
			if auditPath == "" {
				t.Fatalf("exportAuditLogPath() returned empty path")
			}
			realWorkDir, err := resolveRealDir(workDir)
			if err != nil {
				t.Fatalf("resolveRealDir(workDir): %v", err)
			}
			realAuditDir, err := resolveRealDir(filepath.Dir(auditPath))
			if err != nil {
				t.Fatalf("resolveRealDir(auditDir): %v", err)
			}
			if isSameOrWithinDir(realAuditDir, realWorkDir) {
				t.Fatalf("export audit log dir %s must be outside workspace %s", realAuditDir, realWorkDir)
			}

			doReq := func(method, target, body string) (int, string) {
				t.Helper()
				req := httptest.NewRequest(method, target, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+opTok)
				if body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				return rec.Code, rec.Body.String()
			}

			// Operator attempts to read, download, overwrite, delete, mkdir, and upload over audit/export-redaction-audit.jsonl.
			readCode, readBody := doReq(http.MethodGet, "/api/workspace/read?path=audit/export-redaction-audit.jsonl", "")
			if readCode == http.StatusOK || strings.Contains(readBody, "INC-ISO-1001") {
				t.Fatalf("operator read exposed audit log: code=%d body=%s", readCode, readBody)
			}
			dlCode, dlBody := doReq(http.MethodGet, "/api/workspace/download?path=audit/export-redaction-audit.jsonl", "")
			if dlCode == http.StatusOK || strings.Contains(dlBody, "INC-ISO-1001") {
				t.Fatalf("operator download exposed audit log: code=%d body=%s", dlCode, dlBody)
			}
			_, _ = doReq(http.MethodPost, "/api/workspace/write", `{"path":"audit/export-redaction-audit.jsonl","content":"{\"tampered\":\"CANARY\"}\n"}`)
			_, _ = doReq(http.MethodDelete, "/api/workspace/delete?path=audit/export-redaction-audit.jsonl", "")
			_, _ = doReq(http.MethodPost, "/api/workspace/mkdir", `{"path":"audit/export-redaction-audit.jsonl"}`)

			mpBody, mpCT := makeMultipartUpload(t, map[string][]byte{
				"export-redaction-audit.jsonl": []byte(`{"uploaded":"CANARY"}` + "\n"),
			})
			uploadRec := doWSRequest(t, s.Handler(), "Bearer "+opTok, http.MethodPost, "/api/workspace/upload?path=audit", mpBody, mpCT)
			_ = uploadRec

			// Real audit log must remain intact and free of operator tamper canaries.
			rawAfterTamper, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read isolated audit log after operator workspace ops: %v", err)
			}
			if strings.Contains(string(rawAfterTamper), "CANARY") {
				t.Fatalf("isolated audit log was tampered via workspace API: %s", string(rawAfterTamper))
			}
			if !strings.Contains(string(rawAfterTamper), "INC-ISO-1001") {
				t.Fatalf("isolated audit log lost original entry: %s", string(rawAfterTamper))
			}

			// Subsequent admin audit write must still succeed despite workspace audit/export-redaction-audit.jsonl being a directory.
			adminDec2 := exportRedactionDecision{
				Redacted: false,
				Actor:    "admin@example.invalid",
				Reason:   "INC-ISO-1002 second audit entry",
			}
			if err := s.recordUnredactedAudit(nil, adminDec2, auditReq); err != nil {
				t.Fatalf("subsequent recordUnredactedAudit failed: %v", err)
			}
			rawFinal, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read isolated audit log after second write: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(rawFinal)), "\n")
			if len(lines) != 2 {
				t.Fatalf("expected 2 valid JSONL entries, got %d: %s", len(lines), string(rawFinal))
			}
			for i, line := range lines {
				var entry ExportRedactionAuditEntry
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatalf("line %d invalid JSON: %v (%s)", i, err, line)
				}
			}
		})
	}
}

func TestExportAuditDirValidationFailsClosed(t *testing.T) {
	workDir := t.TempDir()
	s := &Server{m: &Manager{dir: workDir}}

	if err := s.SetAuditDir(""); err == nil {
		t.Fatalf("SetAuditDir(\"\") succeeded, want error")
	}
	if err := s.SetAuditDir(workDir); err == nil {
		t.Fatalf("SetAuditDir(workDir) succeeded, want error")
	}
	if err := s.SetAuditDir(filepath.Join(workDir, "audit")); err == nil {
		t.Fatalf("SetAuditDir(workDir/audit) succeeded, want error")
	}

	if runtime.GOOS != "windows" {
		linkParent := t.TempDir()
		linkToWork := filepath.Join(linkParent, "audit-link")
		if err := os.Symlink(filepath.Join(workDir, "audit"), linkToWork); err != nil {
			t.Fatal(err)
		}
		if err := s.SetAuditDir(linkToWork); err == nil {
			t.Fatalf("SetAuditDir(symlink into workDir) succeeded, want error")
		}

		// Relative dangling symlink inside a symlinked parent directory must
		// resolve relative to the real parent directory, not lexically.
		root := t.TempDir()
		realWork := filepath.Join(root, "work")
		realNested := filepath.Join(root, "deep", "nested")
		if err := os.MkdirAll(realWork, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realNested, 0o700); err != nil {
			t.Fatal(err)
		}
		// From root/deep/nested, ../../work/audit resolves to root/work/audit (inside realWork).
		if err := os.Symlink(filepath.Join("..", "..", "work", "audit"), filepath.Join(realNested, "rel-dangling")); err != nil {
			t.Fatal(err)
		}
		// Alias at root/alias -> root/deep/nested so lexical Join(root/alias, ../../work/audit)
		// would erroneously escape above root instead of landing inside root/work/audit.
		aliasDir := filepath.Join(root, "alias")
		if err := os.Symlink(realNested, aliasDir); err != nil {
			t.Fatal(err)
		}
		sRel := &Server{m: &Manager{dir: realWork}}
		if err := sRel.SetAuditDir(filepath.Join(aliasDir, "rel-dangling")); err == nil {
			t.Fatalf("SetAuditDir(relative dangling symlink under symlinked parent into workDir) succeeded, want error")
		}
	}

	// Direct misconfiguration on Server.auditDir must also fail closed at write time.
	s.auditDir = filepath.Join(workDir, "audit")
	err := s.recordUnredactedAudit(nil, exportRedactionDecision{
		Redacted: false,
		Actor:    "admin@example.invalid",
		Reason:   "INC-MISCONFIG",
	}, exportRedactionRequest{Operation: "findings_export"})
	if err == nil {
		t.Fatalf("recordUnredactedAudit succeeded with auditDir inside workspace, want error")
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "audit", exportAuditLogFilename)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no audit file created inside workspace on misconfiguration, stat err=%v", statErr)
	}
}

func TestMigrateLegacyExportAuditLog(t *testing.T) {
	t.Run("fresh_install_noop", func(t *testing.T) {
		auditDir := filepath.Join(t.TempDir(), "audit")
		dataDir := t.TempDir()
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err != nil {
			t.Fatalf("MigrateLegacyExportAuditLog() error = %v", err)
		}
		if _, err := os.Stat(auditDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected fresh install not to create auditDir, stat err=%v", err)
		}
	})

	t.Run("legacy_upgrade_moves_file_and_sets_0600", func(t *testing.T) {
		auditDir := filepath.Join(t.TempDir(), "audit")
		dataDir := t.TempDir()
		legacyDir := filepath.Join(dataDir, "audit")
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
		legacyLine := `{"timestamp":"2026-01-01T00:00:00Z","actor":"admin@example.invalid","operation":"findings_export","redacted":false,"reason":"INC-LEGACY-1"}` + "\n"
		if err := os.WriteFile(legacyPath, []byte(legacyLine), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err != nil {
			t.Fatalf("MigrateLegacyExportAuditLog() error = %v", err)
		}

		destPath := filepath.Join(auditDir, exportAuditLogFilename)
		got, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read migrated audit log: %v", err)
		}
		if string(got) != legacyLine {
			t.Fatalf("migrated content = %q, want %q", string(got), legacyLine)
		}
		info, err := os.Stat(destPath)
		if err != nil {
			t.Fatalf("stat migrated audit log: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("migrated audit log mode = %04o, want 0600", info.Mode().Perm())
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy audit log %s to be removed, stat err=%v", legacyPath, err)
		}
	})

	t.Run("target_exists_appends_preserving_prior_lines", func(t *testing.T) {
		auditDir := filepath.Join(t.TempDir(), "audit")
		dataDir := t.TempDir()
		if err := os.MkdirAll(auditDir, 0o700); err != nil {
			t.Fatal(err)
		}
		destPath := filepath.Join(auditDir, exportAuditLogFilename)
		// Deliberately omit trailing newline to verify newline separation.
		existingLine := `{"timestamp":"2026-01-02T00:00:00Z","actor":"admin@example.invalid","operation":"report","redacted":false,"reason":"INC-EXISTING"}`
		if err := os.WriteFile(destPath, []byte(existingLine), 0o600); err != nil {
			t.Fatal(err)
		}

		legacyDir := filepath.Join(dataDir, "audit")
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
		legacyLine := `{"timestamp":"2026-01-01T00:00:00Z","actor":"admin@example.invalid","operation":"findings_export","redacted":false,"reason":"INC-LEGACY-APPEND"}`
		if err := os.WriteFile(legacyPath, []byte(legacyLine), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err != nil {
			t.Fatalf("MigrateLegacyExportAuditLog() error = %v", err)
		}

		got, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read merged audit log: %v", err)
		}
		want := existingLine + "\n" + legacyLine + "\n"
		if string(got) != want {
			t.Fatalf("merged content = %q, want %q", string(got), want)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy audit log to be removed, stat err=%v", err)
		}
	})

	t.Run("rejects_symlinks_and_non_regular_legacy_paths", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		auditDir := filepath.Join(t.TempDir(), "audit")
		secretOutside := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(secretOutside, []byte("DO_NOT_READ"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Case 1: legacy file itself is a symlink.
		dataDir1 := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dataDir1, "audit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretOutside, filepath.Join(dataDir1, "audit", exportAuditLogFilename)); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir1); err == nil {
			t.Fatalf("expected error when legacy audit file is a symlink")
		}

		// Case 2: legacy audit directory is a symlink.
		dataDir2 := t.TempDir()
		outsideAuditDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outsideAuditDir, exportAuditLogFilename), []byte("OUTSIDE\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideAuditDir, filepath.Join(dataDir2, "audit")); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir2); err == nil {
			t.Fatalf("expected error when legacy audit dir is a symlink")
		}

		// Case 3: legacy file path is a directory.
		dataDir3 := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dataDir3, "audit", exportAuditLogFilename), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir3); err == nil {
			t.Fatalf("expected error when legacy audit file path is a directory")
		}

		// Ensure nothing leaked into auditDir.
		if _, err := os.Stat(filepath.Join(auditDir, exportAuditLogFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no migrated file on rejected legacy paths, stat err=%v", err)
		}
	})

	t.Run("rejects_target_inside_workspace", func(t *testing.T) {
		dataDir := t.TempDir()
		legacyDir := filepath.Join(dataDir, "audit")
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
		if err := os.WriteFile(legacyPath, []byte(`{"reason":"KEEP"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyExportAuditLog(filepath.Join(dataDir, "audit"), dataDir); err == nil {
			t.Fatalf("expected error when auditDir is inside dataDir")
		}
		if err := MigrateLegacyExportAuditLog(dataDir, dataDir); err == nil {
			t.Fatalf("expected error when auditDir equals dataDir")
		}
		// Legacy file must be preserved when failing closed.
		if _, err := os.Stat(legacyPath); err != nil {
			t.Fatalf("expected legacy file to remain preserved on fail-closed error, stat err=%v", err)
		}
	})

	t.Run("retry_after_remove_failure_when_target_exists_does_not_duplicate", func(t *testing.T) {
		auditDir := filepath.Join(t.TempDir(), "audit")
		dataDir := t.TempDir()
		if err := os.MkdirAll(auditDir, 0o700); err != nil {
			t.Fatal(err)
		}
		destPath := filepath.Join(auditDir, exportAuditLogFilename)
		// Deliberately omit trailing newline on existing destination to exercise newline separation + retry.
		existingLine := `{"timestamp":"2026-01-01T00:00:00Z","actor":"admin@example.invalid","operation":"report","redacted":false,"reason":"INC-EXISTING-BEFORE-RETRY"}`
		if err := os.WriteFile(destPath, []byte(existingLine), 0o600); err != nil {
			t.Fatal(err)
		}

		legacyDir := filepath.Join(dataDir, "audit")
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
		legacyLine1 := `{"timestamp":"2026-01-02T00:00:00Z","actor":"admin@example.invalid","operation":"findings_export","redacted":false,"reason":"INC-LEGACY-RETRY-1"}`
		legacyLine2 := `{"timestamp":"2026-01-03T00:00:00Z","actor":"admin@example.invalid","operation":"task_archive","redacted":false,"reason":"INC-LEGACY-RETRY-2"}`
		if err := os.WriteFile(legacyPath, []byte(legacyLine1+"\n"+legacyLine2), 0o600); err != nil {
			t.Fatal(err)
		}

		origRemove := removeLegacyExportAuditFile
		t.Cleanup(func() { removeLegacyExportAuditFile = origRemove })

		removeAttempts := 0
		removeLegacyExportAuditFile = func(path string) error {
			removeAttempts++
			if removeAttempts == 1 {
				return errors.New("simulated legacy source remove failure")
			}
			return origRemove(path)
		}

		// First attempt appends to existing destination, then fails when removing the legacy source.
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err == nil {
			t.Fatalf("first MigrateLegacyExportAuditLog() succeeded, want simulated remove error")
		}
		if _, err := os.Stat(legacyPath); err != nil {
			t.Fatalf("expected legacy file to remain after failed remove, stat err=%v", err)
		}

		// Second attempt (next startup) must detect the already-appended rows, avoid duplicating them, and remove the source.
		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err != nil {
			t.Fatalf("retry MigrateLegacyExportAuditLog() error = %v", err)
		}
		if removeAttempts != 2 {
			t.Fatalf("remove attempts = %d, want 2", removeAttempts)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy file to be removed after retry, stat err=%v", err)
		}

		got, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read destination audit log after retry: %v", err)
		}
		want := existingLine + "\n" + legacyLine1 + "\n" + legacyLine2 + "\n"
		if string(got) != want {
			t.Fatalf("destination after retry = %q, want %q", string(got), want)
		}
		info, err := os.Stat(destPath)
		if err != nil {
			t.Fatalf("stat destination audit log: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("destination mode after retry = %04o, want 0600", info.Mode().Perm())
		}
	})

	t.Run("retry_after_crash_before_remove_when_target_matches_legacy_does_not_duplicate", func(t *testing.T) {
		auditDir := filepath.Join(t.TempDir(), "audit")
		dataDir := t.TempDir()
		if err := os.MkdirAll(auditDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyDir := filepath.Join(dataDir, "audit")
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}

		legacyLine := `{"timestamp":"2026-01-04T00:00:00Z","actor":"admin@example.invalid","operation":"findings_export","redacted":false,"reason":"INC-CRASH-RECOVERY"}` + "\n"
		destPath := filepath.Join(auditDir, exportAuditLogFilename)
		legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
		// Simulate a crash after writing & syncing destPath (even with looser mode) but before removing legacyPath.
		if err := os.WriteFile(destPath, []byte(legacyLine), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath, []byte(legacyLine), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyExportAuditLog(auditDir, dataDir); err != nil {
			t.Fatalf("crash-recovery MigrateLegacyExportAuditLog() error = %v", err)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy file to be removed on recovery, stat err=%v", err)
		}
		got, err := os.ReadFile(destPath)
		if err != nil {
			t.Fatalf("read destination audit log: %v", err)
		}
		if string(got) != legacyLine {
			t.Fatalf("destination after crash recovery = %q, want %q", string(got), legacyLine)
		}
		info, err := os.Stat(destPath)
		if err != nil {
			t.Fatalf("stat destination audit log: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("destination mode after crash recovery = %04o, want 0600", info.Mode().Perm())
		}
	})
}

func TestExportAuditLogPersistsAcrossContainerRecreate(t *testing.T) {
	// 1. Verify Dockerfile and docker-compose.yml persist /app/audit with non-root permissions.
	dockerfileRaw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dockerfile := string(dockerfileRaw)
	for _, want := range []string{
		"mkdir -p /app/data /app/audit",
		"chmod 700 /app/audit",
		"chown -R artex:artex /app /app/data /app/audit",
		`VOLUME ["/app/data", "/app/audit"]`,
		"USER artex",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Fatalf("Dockerfile missing required isolated audit persistence/permission directive %q", want)
		}
	}

	composeRaw, err := os.ReadFile(filepath.Join("..", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	compose := string(composeRaw)
	for _, want := range []string{
		"- ./data:/app/data",
		"- auditdata:/app/audit",
		"\n  auditdata:",
	} {
		if !strings.Contains(compose, want) {
			t.Fatalf("docker-compose.yml missing required isolated audit volume configuration %q", want)
		}
	}

	// 2. Simulate container 1 -> recreate -> container 2 with persistent dataDir & auditDir
	// and ephemeral per-container state discarded between runs.
	persistentDataDir := t.TempDir()
	persistentAuditDir := t.TempDir()
	if err := os.Chmod(persistentAuditDir, 0o700); err != nil {
		t.Fatal(err)
	}

	legacyDir := filepath.Join(persistentDataDir, "audit")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(legacyDir, exportAuditLogFilename)
	legacyEntry := ExportRedactionAuditEntry{
		Timestamp: "2026-01-01T00:00:00Z",
		Actor:     "admin@example.invalid",
		Operation: "findings_export",
		Format:    "md-single",
		Scope:     "selected",
		Redacted:  false,
		Reason:    "INC-RECREATE-LEGACY pre-upgrade history",
	}
	legacyRaw, err := json.Marshal(legacyEntry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, append(legacyRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Container 1 boot: migrates legacy entry out of persistentDataDir into persistentAuditDir,
	// then records a new unredacted export audit entry.
	if err := MigrateLegacyExportAuditLog(persistentAuditDir, persistentDataDir); err != nil {
		t.Fatalf("container 1 MigrateLegacyExportAuditLog: %v", err)
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy workspace audit log to be removed on container 1 boot, stat err=%v", err)
	}
	srv1 := &Server{m: &Manager{dir: persistentDataDir}}
	if err := srv1.SetAuditDir(persistentAuditDir); err != nil {
		t.Fatalf("container 1 SetAuditDir: %v", err)
	}
	if err := srv1.recordUnredactedAudit(nil, exportRedactionDecision{
		Redacted: false,
		Actor:    "admin@example.invalid",
		Reason:   "INC-RECREATE-NEW container-1 entry",
	}, exportRedactionRequest{
		Operation:  "findings_export",
		Format:     "json",
		Scope:      "selected",
		FindingIDs: []int64{101},
	}); err != nil {
		t.Fatalf("container 1 recordUnredactedAudit: %v", err)
	}

	// Container 2 boot (recreated container reusing persistentDataDir and persistentAuditDir):
	// migration is a no-op, both the migrated legacy entry and new entry survive, and new writes append cleanly.
	if err := MigrateLegacyExportAuditLog(persistentAuditDir, persistentDataDir); err != nil {
		t.Fatalf("container 2 MigrateLegacyExportAuditLog: %v", err)
	}
	srv2 := &Server{m: &Manager{dir: persistentDataDir}}
	if err := srv2.SetAuditDir(persistentAuditDir); err != nil {
		t.Fatalf("container 2 SetAuditDir: %v", err)
	}
	auditPath := srv2.exportAuditLogPath()
	rawAfterRecreate, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log after recreate: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawAfterRecreate)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 entries (legacy + new) after recreate, got %d: %s", len(lines), string(rawAfterRecreate))
	}
	var gotEntries []ExportRedactionAuditEntry
	for i, line := range lines {
		var entry ExportRedactionAuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d invalid JSON after recreate: %v (%s)", i, err, line)
		}
		gotEntries = append(gotEntries, entry)
	}
	if gotEntries[0].Reason != "INC-RECREATE-LEGACY pre-upgrade history" {
		t.Fatalf("entry 0 reason = %q, want legacy entry", gotEntries[0].Reason)
	}
	if gotEntries[1].Reason != "INC-RECREATE-NEW container-1 entry" {
		t.Fatalf("entry 1 reason = %q, want container-1 new entry", gotEntries[1].Reason)
	}
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("stat audit log after recreate: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode after recreate = %04o, want 0600", info.Mode().Perm())
	}

	// Confirm container 2 can continue appending new entries cleanly.
	if err := srv2.recordUnredactedAudit(nil, exportRedactionDecision{
		Redacted: false,
		Actor:    "admin@example.invalid",
		Reason:   "INC-RECREATE-AFTER container-2 entry",
	}, exportRedactionRequest{
		Operation: "report",
		Scope:     "task",
	}); err != nil {
		t.Fatalf("container 2 recordUnredactedAudit: %v", err)
	}
	rawFinal, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read final audit log: %v", err)
	}
	finalLines := strings.Split(strings.TrimSpace(string(rawFinal)), "\n")
	if len(finalLines) != 3 {
		t.Fatalf("expected 3 entries after container 2 write, got %d: %s", len(finalLines), string(rawFinal))
	}
}
