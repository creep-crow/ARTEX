package server

import (
	"context"
	"encoding/json"
	"fmt"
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
