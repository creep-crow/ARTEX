package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsExportSARIFAndHTML(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)

	// Add a second finding with critical severity & XSS payload in summary/evidence.
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*finding.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	crit, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Worker:        "test",
		VulnClass:     "SQL Injection",
		Name:          "高危注入 <script>alert(1)</script>",
		Severity:      db.SeverityCritical,
		Summary:       "测试摘要 <script>window.__xss=1</script>",
		Evidence:      "GET /login?id=1' OR 1=1--",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. SARIF export with scope=all
	w := req("GET", "/api/exploration/findings/export?format=sarif&scope=all", "")
	if w.Code != 200 {
		t.Fatalf("sarif scope=all: status %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/sarif+json" {
		t.Fatalf("sarif Content-Type = %q, want application/sarif+json", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, ".sarif.json") {
		t.Fatalf("sarif Content-Disposition = %q, want .sarif.json", cd)
	}
	var sarifDoc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("sarif invalid json: %v", err)
	}
	if sarifDoc.Version != "2.1.0" || len(sarifDoc.Runs) != 1 || sarifDoc.Runs[0].Tool.Driver.Name != "ARTEX" {
		t.Fatalf("unexpected sarif envelope: %+v", sarifDoc)
	}
	if len(sarifDoc.Runs[0].Results) < 2 {
		t.Fatalf("expected at least 2 sarif results, got %d", len(sarifDoc.Runs[0].Results))
	}

	// 2. HTML export with scope=filtered (only critical)
	w = req("GET", "/api/exploration/findings/export?format=html&scope=filtered&severity=critical", "")
	if w.Code != 200 {
		t.Fatalf("html scope=filtered: status %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("html Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, ".html") {
		t.Fatalf("html Content-Disposition = %q, want .html", cd)
	}
	htmlBody := w.Body.String()
	if !strings.Contains(htmlBody, "<!DOCTYPE html>") || !strings.Contains(htmlBody, "@media print") {
		t.Fatalf("html export missing expected self-contained structure")
	}
	if strings.Contains(htmlBody, "<script>") {
		t.Fatalf("html export must escape <script> tags")
	}
	if !strings.Contains(htmlBody, "&lt;script&gt;window.__xss=1&lt;/script&gt;") {
		t.Fatalf("html export missing escaped summary text")
	}

	// 3. SARIF and HTML export with scope=selected
	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=sarif&scope=selected&ids=%d", crit.FindingID), "")
	if w.Code != 200 {
		t.Fatalf("sarif scope=selected: status %d body=%s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("sarif selected invalid json: %v", err)
	}
	if len(sarifDoc.Runs[0].Results) != 1 || sarifDoc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("expected 1 error result for selected critical finding, got %+v", sarifDoc.Runs[0].Results)
	}

	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=html&scope=selected&ids=%d", crit.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Finding #") {
		t.Fatalf("html scope=selected: status %d", w.Code)
	}

	// 4. Invalid format still returns HTTP 400
	w = req("GET", "/api/exploration/findings/export?format=unknown&scope=all", "")
	if w.Code != 400 {
		t.Fatalf("unknown format: status %d, want 400", w.Code)
	}
}

func TestFindingsExportAllFormats(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	ctx := context.Background()

	// Seed two traffic flows and bind them to finding f, then reorder them.
	bodyA := []byte("first-traffic-response-body")
	bodyB := bytes.Repeat([]byte{0x00, 0xff, 'A', 'Z'}, 1024)
	seedServerEvidenceFlow(t, s, "exp-flow-a", bodyA)
	seedServerEvidenceFlow(t, s, "exp-flow-b", bodyB)

	bound, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{
		{TrafficID: "exp-flow-a", Role: "baseline", Note: "flow A"},
		{TrafficID: "exp-flow-b", Role: "proof", Note: "flow B"},
	})
	if err != nil {
		t.Fatal(err)
	}
	reordered := []int64{bound.Bindings[1].ID, bound.Bindings[0].ID}
	if err := s.m.pg.EditFindingTraffic(ctx, f.FindingID, 0, bound.Version, nil, nil, false, reordered); err != nil {
		t.Fatal(err)
	}
	updated, err := s.m.pg.GetFindingTraffic(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	ver := updated.Version
	if _, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, f.NodeID, "## Bound Report\nDetails here.", &ver); err != nil {
		t.Fatal(err)
	}

	// Create a second finding with zero traffic bindings.
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.pg.GetTask(*finding.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteFindingsByTask(task.ID) })
	zeroFinding, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Worker:        "test",
		VulnClass:     "IDOR",
		Name:          "Zero Binding Finding",
		Severity:      db.SeverityHigh,
		Summary:       "finding without traffic bindings",
		Evidence:      "GET /api/item/2",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	zeroVer := zeroFinding.Traffic.Version
	if _, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, zeroFinding.NodeID, "## Zero Report", &zeroVer); err != nil {
		t.Fatal(err)
	}

	// 1. Empty exports (task_id + severity=critical matches zero findings) across all 6 formats.
	emptyFormats := []struct {
		format      string
		contentType string
	}{
		{"md-single", "text/markdown; charset=utf-8"},
		{"md-zip", "application/zip"},
		{"csv", "text/csv; charset=utf-8"},
		{"json", "application/json; charset=utf-8"},
		{"sarif", "application/sarif+json"},
		{"html", "text/html; charset=utf-8"},
	}
	for _, tc := range emptyFormats {
		w := req("GET", fmt.Sprintf("/api/exploration/findings/export?format=%s&scope=filtered&task_id=%d&severity=critical", tc.format, task.ID), "")
		if w.Code != 200 {
			t.Fatalf("empty %s: status %d body=%s", tc.format, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); ct != tc.contentType {
			t.Fatalf("empty %s Content-Type = %q, want %q", tc.format, ct, tc.contentType)
		}
		if tc.format == "json" {
			var arr []FindingDTO
			if err := json.Unmarshal(w.Body.Bytes(), &arr); err != nil || len(arr) != 0 {
				t.Fatalf("empty json: err=%v len=%d", err, len(arr))
			}
		}
	}

	// 2. md-single (scope=all)
	w := req("GET", "/api/exploration/findings/export?format=md-single&scope=all", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "## Bound Report") || !strings.Contains(w.Body.String(), "## Zero Report") {
		t.Fatalf("md-single: status=%d body=%s", w.Code, w.Body.String())
	}

	// 3. md-zip (scope=filtered&task_id=...): verify ZIP entries, default-on binary
	// omission, and byte-for-byte binary body integrity under authorized opt-out.
	// Scoped to this test's task so leftover findings from earlier tests in the
	// shared Postgres DB (whose t.TempDir() blob dirs were already removed) are excluded.
	readZipEntries := func(raw []byte) map[string][]byte {
		t.Helper()
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Fatalf("md-zip invalid archive: %v", err)
		}
		files := make(map[string][]byte, len(zr.File))
		for _, zf := range zr.File {
			rc, err := zf.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			files[zf.Name] = data
		}
		return files
	}

	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=md-zip&scope=filtered&task_id=%d", task.ID), "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("md-zip: status=%d ct=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	if got := w.Header().Get("X-Artex-Redacted"); got != "true" {
		t.Fatalf("md-zip X-Artex-Redacted = %q, want true", got)
	}
	zipFiles := readZipEntries(w.Body.Bytes())
	for _, bindingID := range reordered {
		prefix := fmt.Sprintf("evidence/%d/%d/", f.FindingID, bindingID)
		if _, ok := zipFiles[prefix+"manifest.json"]; !ok {
			t.Fatalf("md-zip missing %smanifest.json", prefix)
		}
		if gotBody := string(zipFiles[prefix+"response.bin"]); !strings.HasPrefix(gotBody, "[BODY OMITTED:") {
			t.Fatalf("md-zip %sresponse.bin expected default-on binary omission placeholder, got %q", prefix, gotBody)
		}
	}

	// Verify byte-for-byte binary body integrity when admin opt-out is explicitly authorized.
	prevAllow := s.allowUnredactedExports
	s.allowUnredactedExports = true
	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=md-zip&scope=filtered&task_id=%d&redaction=off&reason=verify-binary-integrity", task.ID), "")
	s.allowUnredactedExports = prevAllow
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("md-zip unredacted: status=%d ct=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	if got := w.Header().Get("X-Artex-Redacted"); got != "false" {
		t.Fatalf("md-zip unredacted X-Artex-Redacted = %q, want false", got)
	}
	unredactedZipFiles := readZipEntries(w.Body.Bytes())
	for idx, bindingID := range reordered {
		prefix := fmt.Sprintf("evidence/%d/%d/", f.FindingID, bindingID)
		if _, ok := unredactedZipFiles[prefix+"manifest.json"]; !ok {
			t.Fatalf("md-zip unredacted missing %smanifest.json", prefix)
		}
		wantBody := bodyB
		if idx == 1 {
			wantBody = bodyA
		}
		if gotBody := unredactedZipFiles[prefix+"response.bin"]; !bytes.Equal(gotBody, wantBody) {
			t.Fatalf("md-zip unredacted %sresponse.bin mismatch: got %d bytes, want %d bytes", prefix, len(gotBody), len(wantBody))
		}
	}

	// 4. csv (scope=all)
	w = req("GET", "/api/exploration/findings/export?format=csv&scope=all", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("csv: status=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	rows, err := csv.NewReader(bytes.NewReader(w.Body.Bytes())).ReadAll()
	if err != nil || len(rows) < 3 {
		t.Fatalf("csv: err=%v rows=%d", err, len(rows))
	}

	// 5. json (scope=all): verify ordered bindings and zero-binding empty slice.
	w = req("GET", "/api/exploration/findings/export?format=json&scope=all", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("json: status=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	var dtos []FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &dtos); err != nil {
		t.Fatalf("json decode failed: %v", err)
	}
	var foundBound, foundZero bool
	for _, dto := range dtos {
		switch dto.ID {
		case fmt.Sprint(f.FindingID):
			foundBound = true
			if len(dto.TrafficBindings) != 2 {
				t.Fatalf("json bound finding bindings len=%d, want 2", len(dto.TrafficBindings))
			}
			if dto.TrafficBindings[0].ID != reordered[0] || dto.TrafficBindings[1].ID != reordered[1] {
				t.Fatalf("json bindings order = [%d, %d], want %v", dto.TrafficBindings[0].ID, dto.TrafficBindings[1].ID, reordered)
			}
			if dto.Report != "## Bound Report\nDetails here." {
				t.Fatalf("json bound report = %q", dto.Report)
			}
		case fmt.Sprint(zeroFinding.FindingID):
			foundZero = true
			if dto.TrafficBindings != nil && len(dto.TrafficBindings) != 0 {
				t.Fatalf("json zero finding expected 0 bindings, got %d", len(dto.TrafficBindings))
			}
			if dto.Report != "## Zero Report" {
				t.Fatalf("json zero report = %q", dto.Report)
			}
		}
	}
	if !foundBound || !foundZero {
		t.Fatalf("json export missing findings: foundBound=%v foundZero=%v", foundBound, foundZero)
	}

	// 6. sarif and html (scope=all)
	w = req("GET", "/api/exploration/findings/export?format=sarif&scope=all", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/sarif+json" {
		t.Fatalf("sarif: status=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	w = req("GET", "/api/exploration/findings/export?format=html&scope=all", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(w.Body.String(), "Zero Binding Finding") {
		t.Fatalf("html: status=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
}
