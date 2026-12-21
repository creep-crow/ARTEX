package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/golang-jwt/jwt/v5"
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
	missingRoleToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Username:     "legacy-no-role",
		Email:        "legacy-no-role@example.invalid",
		TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "ses-missing-role",
			Subject:   "usr-missing-role",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	legacyNoRoleToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "legacy-no-role",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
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
			if _, ok := verifyAdminJWT(tc.token, s.jwtKey); ok {
				t.Fatalf("verifyAdminJWT unexpectedly accepted %s", tc.name)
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
	if _, err := os.Stat(s.exportAuditLogPath()); !os.IsNotExist(err) {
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
