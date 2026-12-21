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
	if entry.Actor != "ARTEX" || entry.Operation != "findings_export" || entry.Format != "md-single" ||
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
		Redacted bool `json:"redacted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.Redacted {
		t.Fatalf("expected queued archive redacted=false on authorized opt-out")
	}
}
