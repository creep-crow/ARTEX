package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestInterceptDecideAuditAndExportHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	reviewerToken, reviewerUser := testAuthToken(t, s, db.RoleReviewer)

	scope := "approval-http-audit-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	rule, err := d.CreateInterceptRule("http audit fixture", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	pendingID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"echo synthetic-governance-check"}`), "rule ask", &db.InterceptAudit{
		RunID: "run-synth", ToolUseID: "call-synth", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}

	postDecide := func(id int64, body any, token string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", id), bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	get := func(path string, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Missing rationale -> 400.
	if rec := postDecide(pendingID, map[string]any{"decision": "allowed"}, reviewerToken); rec.Code != 400 {
		t.Fatalf("missing rationale: got %d want 400 (%s)", rec.Code, rec.Body.String())
	}
	// Whitespace-only rationale -> 400.
	if rec := postDecide(pendingID, map[string]any{"decision": "allowed", "rationale": "   \t\n "}, reviewerToken); rec.Code != 400 {
		t.Fatalf("whitespace rationale: got %d want 400 (%s)", rec.Code, rec.Body.String())
	}
	// Too-long rationale (>1000 runes) -> 400.
	if rec := postDecide(pendingID, map[string]any{"decision": "allowed", "rationale": strings.Repeat("a", 1001)}, reviewerToken); rec.Code != 400 {
		t.Fatalf("oversized rationale: got %d want 400 (%s)", rec.Code, rec.Body.String())
	}

	// Valid rationale -> 200 and stores decided_by, resolution_type, rationale.
	validRationale := "  Verified read-only synthetic governance check  "
	if rec := postDecide(pendingID, map[string]any{"decision": "allowed", "rationale": validRationale}, reviewerToken); rec.Code != 200 {
		t.Fatalf("valid decide: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}

	// Repeating decision -> 409 without altering stored fields.
	if rec := postDecide(pendingID, map[string]any{"decision": "denied", "rationale": "second attempt"}, reviewerToken); rec.Code != 409 {
		t.Fatalf("repeat decide: got %d want 409 (%s)", rec.Code, rec.Body.String())
	}

	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil {
		t.Fatalf("get detail: %v", err)
	}
	wantRationale := "Verified read-only synthetic governance check"
	if detail.Status != "allowed" || detail.ResolutionType != db.ResolutionHumanApproved || detail.DecidedBy != reviewerUser.Email || detail.DecidedByID != reviewerUser.ID || detail.DecidedByEmail != reviewerUser.Email || detail.DecidedByRole != db.RoleReviewer || detail.Rationale != wantRationale || detail.DecisionJustification != wantRationale {
		t.Fatalf("stored row mismatch: %+v", detail.InterceptApprovalRow)
	}
	if detail.Audit == nil || detail.Audit.ResolutionType != db.ResolutionHumanApproved || detail.Audit.DecidedBy != reviewerUser.Email || detail.Audit.DecidedByID != reviewerUser.ID || detail.Audit.DecidedByEmail != reviewerUser.Email || detail.Audit.DecidedByRole != db.RoleReviewer || detail.Audit.Rationale != wantRationale {
		t.Fatalf("stored audit mismatch: %+v", detail.Audit)
	}

	// Add a second record with formula-injection prefix in rationale to verify CSV neutralization.
	formulaID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Write", []byte(`{"path":"=CMD|' /C calc'!A0"}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	if rec := postDecide(formulaID, map[string]any{"decision": "denied", "rationale": "=HYPERLINK(\"http://evil\",\"click\")"}, reviewerToken); rec.Code != 200 {
		t.Fatalf("formula decide: got %d (%s)", rec.Code, rec.Body.String())
	}

	// Pin created_at for deterministic RFC 3339 date-range filtering.
	pinTime := time.Date(2031, 6, 15, 10, 30, 0, 0, time.UTC)
	if _, err := d.Exec(`UPDATE intercept_pending SET created_at=$2 WHERE id IN ($1,$3)`, pendingID, pinTime, formulaID); err != nil {
		t.Fatal(err)
	}

	// Invalid filter params -> 400.
	for _, bad := range []string{
		"/api/intercept/history?resolution_type=bogus",
		"/api/intercept/history?from=not-a-date",
		"/api/intercept/history?to=not-a-date",
		"/api/intercept/history?from=2031-06-16T00:00:00Z&to=2031-06-15T00:00:00Z",
		"/api/intercept/history/export?format=xml",
	} {
		if rec := get(bad, reviewerToken); rec.Code != 400 {
			t.Fatalf("bad query %s: got %d want 400", bad, rec.Code)
		}
	}

	// Unauthenticated export -> 401.
	if rec := get("/api/intercept/history/export?format=csv", ""); rec.Code != 401 {
		t.Fatalf("unauthenticated export: got %d want 401", rec.Code)
	}

	// History query with resolution_type=human_approved, tool_name=Bash, RFC 3339 from & to.
	fromStr := pinTime.Add(-time.Minute).Format(time.RFC3339)
	toStr := pinTime.Add(time.Minute).Format(time.RFC3339)
	query := fmt.Sprintf("resolution_type=human_approved&tool_name=Bash&decided_by=%s&from=%s&to=%s", reviewerUser.Email, fromStr, toStr)
	rec := get("/api/intercept/history?"+query, reviewerToken)
	if rec.Code != 200 {
		t.Fatalf("history filter: got %d (%s)", rec.Code, rec.Body.String())
	}
	var histResp struct {
		Items []db.InterceptApprovalRow `json:"items"`
		Total int                       `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &histResp); err != nil {
		t.Fatal(err)
	}
	if histResp.Total != 1 || len(histResp.Items) != 1 || histResp.Items[0].ID != pendingID {
		t.Fatalf("history filter mismatch: total=%d items=%+v", histResp.Total, histResp.Items)
	}

	// JSON export.
	jsonRec := get("/api/intercept/history/export?format=json&"+query, reviewerToken)
	if jsonRec.Code != 200 {
		t.Fatalf("json export: got %d (%s)", jsonRec.Code, jsonRec.Body.String())
	}
	if ct := jsonRec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("unexpected json content-type: %q", ct)
	}
	var exportedJSON []map[string]any
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &exportedJSON); err != nil {
		t.Fatalf("decode json export: %v", err)
	}
	if len(exportedJSON) != 1 {
		t.Fatalf("json export len=%d want 1", len(exportedJSON))
	}
	item := exportedJSON[0]
	for _, field := range []string{"approval_id", "tool_name", "decision_source", "resolution_type", "decided_by", "decided_at", "rationale"} {
		if _, ok := item[field]; !ok {
			t.Fatalf("json export missing field %q: %+v", field, item)
		}
	}
	if _, hasToolInput := item["tool_input"]; hasToolInput {
		t.Fatalf("json export unexpectedly included raw tool_input: %+v", item)
	}
	if int64(item["approval_id"].(float64)) != pendingID || item["tool_name"] != "Bash" || item["decision_source"] != "rule" || item["resolution_type"] != "human_approved" || item["decided_by"] != reviewerUser.Email || item["decided_by_id"] != reviewerUser.ID || item["decided_by_role"] != db.RoleReviewer || item["rationale"] != wantRationale {
		t.Fatalf("json export record mismatch: %+v", item)
	}
	jsonCreatedAt, ok := item["created_at"].(string)
	if !ok || !strings.HasSuffix(jsonCreatedAt, "Z") {
		t.Fatalf("json export created_at must be UTC RFC3339 string ending in Z, got %#v", item["created_at"])
	}
	if _, err := time.Parse(time.RFC3339, jsonCreatedAt); err != nil {
		t.Fatalf("json export created_at not RFC3339: %q (%v)", jsonCreatedAt, err)
	}
	jsonDecidedAt, ok := item["decided_at"].(string)
	if !ok || !strings.HasSuffix(jsonDecidedAt, "Z") {
		t.Fatalf("json export decided_at must be UTC RFC3339 string ending in Z, got %#v", item["decided_at"])
	}
	if _, err := time.Parse(time.RFC3339, jsonDecidedAt); err != nil {
		t.Fatalf("json export decided_at not RFC3339: %q (%v)", jsonDecidedAt, err)
	}

	// Add an undecided pending row to verify JSON serializes "decided_at": null while CSV emits "".
	openPendingID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Read", []byte(`{"path":"/tmp/synth"}`), "")
	if err != nil {
		t.Fatal(err)
	}
	openJSONRec := get("/api/intercept/history/export?format=json&status=pending&task_id="+scope, reviewerToken)
	if openJSONRec.Code != 200 {
		t.Fatalf("pending json export: got %d (%s)", openJSONRec.Code, openJSONRec.Body.String())
	}
	var pendingExportedJSON []map[string]any
	if err := json.Unmarshal(openJSONRec.Body.Bytes(), &pendingExportedJSON); err != nil {
		t.Fatalf("decode pending json export: %v", err)
	}
	if len(pendingExportedJSON) != 1 || int64(pendingExportedJSON[0]["approval_id"].(float64)) != openPendingID {
		t.Fatalf("pending json export mismatch: %+v", pendingExportedJSON)
	}
	if decidedVal, exists := pendingExportedJSON[0]["decided_at"]; !exists || decidedVal != nil {
		t.Fatalf("pending json export decided_at = %#v (exists=%v), want nil", decidedVal, exists)
	}
	if pendingCreatedAt, ok := pendingExportedJSON[0]["created_at"].(string); !ok || !strings.HasSuffix(pendingCreatedAt, "Z") {
		t.Fatalf("pending json export created_at must be UTC RFC3339 ending in Z, got %#v", pendingExportedJSON[0]["created_at"])
	}

	// CSV export (all rows in scope to also verify formula injection neutralization and JSON/CSV timestamp parity).
	csvRec := get("/api/intercept/history/export?format=csv&task_id="+scope, reviewerToken)
	if csvRec.Code != 200 {
		t.Fatalf("csv export: got %d (%s)", csvRec.Code, csvRec.Body.String())
	}
	if ct := csvRec.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("unexpected csv content-type: %q", ct)
	}
	records, err := csv.NewReader(bytes.NewReader(csvRec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv export: %v", err)
	}
	if len(records) != 4 { // header + 3 rows
		t.Fatalf("csv row count=%d want 4", len(records))
	}
	headerIdx := map[string]int{}
	for i, col := range records[0] {
		headerIdx[col] = i
	}
	if _, hasToolInput := headerIdx["tool_input"]; hasToolInput {
		t.Fatalf("csv header unexpectedly included tool_input: %v", records[0])
	}
	for _, reqCol := range []string{"approval_id", "tool_name", "decision_source", "resolution_type", "decided_by", "decided_at", "created_at", "rationale"} {
		if _, ok := headerIdx[reqCol]; !ok {
			t.Fatalf("csv header missing %q: %v", reqCol, records[0])
		}
	}
	foundFormula := false
	foundBash := false
	foundOpenPending := false
	for _, row := range records[1:] {
		if row[headerIdx["tool_name"]] == "Write" {
			foundFormula = true
			if !strings.HasPrefix(row[headerIdx["rationale"]], "'=") {
				t.Fatalf("csv formula rationale not neutralized: %q", row[headerIdx["rationale"]])
			}
		}
		if row[headerIdx["approval_id"]] == fmt.Sprintf("%d", pendingID) {
			foundBash = true
			if row[headerIdx["created_at"]] != jsonCreatedAt {
				t.Fatalf("created_at mismatch between CSV (%q) and JSON (%q)", row[headerIdx["created_at"]], jsonCreatedAt)
			}
			if row[headerIdx["decided_at"]] != jsonDecidedAt {
				t.Fatalf("decided_at mismatch between CSV (%q) and JSON (%q)", row[headerIdx["decided_at"]], jsonDecidedAt)
			}
		}
		if row[headerIdx["approval_id"]] == fmt.Sprintf("%d", openPendingID) {
			foundOpenPending = true
			if row[headerIdx["decided_at"]] != "" {
				t.Fatalf("pending csv decided_at = %q, want empty string", row[headerIdx["decided_at"]])
			}
		}
	}
	if !foundFormula {
		t.Fatal("formula test row missing from CSV export")
	}
	if !foundBash {
		t.Fatal("decided Bash row missing from CSV export")
	}
	if !foundOpenPending {
		t.Fatal("pending Read row missing from CSV export")
	}
}

func TestInterceptExportOmitsRawToolInputSecrets(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	reviewerToken, _ := testAuthToken(t, s, db.RoleReviewer)

	scope := "approval-export-secret-omit-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	rule, err := d.CreateInterceptRule("secret redaction fixture", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	// Synthetic sensitive values stored inside raw tool_input (including tokens,
	// passwords, DSN credentials, and arbitrary secret fields).
	syntheticSecrets := []string{
		"synth_bearer_tok_9f8e7d6c5b4a3210",
		"SynthPass#2031!Secret",
		"sk-synth-live-0123456789abcdef012345",
		"synth_pg_pw_4321",
		"synth_custom_cookie_val_7788",
	}
	rawInput, err := json.Marshal(map[string]any{
		"command": fmt.Sprintf(
			"curl -H 'Authorization: Bearer %s' --password %s postgres://admin:%s@127.0.0.1:5432/app",
			syntheticSecrets[0], syntheticSecrets[1], syntheticSecrets[3],
		),
		"api_key":     syntheticSecrets[2],
		"custom_note": syntheticSecrets[4],
	})
	if err != nil {
		t.Fatal(err)
	}

	pendingID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Bash", rawInput, "rule ask")
	if err != nil {
		t.Fatal(err)
	}
	decideBody, _ := json.Marshal(map[string]any{
		"decision":  "denied",
		"rationale": "Denied command containing synthetic credentials",
	})
	decideReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), bytes.NewReader(decideBody))
	decideReq.Header.Set("Content-Type", "application/json")
	decideReq.Header.Set("Authorization", "Bearer "+reviewerToken)
	decideRec := httptest.NewRecorder()
	h.ServeHTTP(decideRec, decideReq)
	if decideRec.Code != 200 {
		t.Fatalf("decide failed: %d (%s)", decideRec.Code, decideRec.Body.String())
	}

	for _, format := range []string{"json", "csv"} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/intercept/history/export?format=%s&task_id=%s", format, scope), nil)
		req.Header.Set("Authorization", "Bearer "+reviewerToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s export failed: %d (%s)", format, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, secret := range syntheticSecrets {
			if strings.Contains(body, secret) {
				t.Fatalf("%s export leaked synthetic secret %q in body:\n%s", format, secret, body)
			}
		}

		if format == "json" {
			var exported []map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
				t.Fatalf("decode json export: %v", err)
			}
			if len(exported) != 1 {
				t.Fatalf("json export count=%d want 1", len(exported))
			}
			if _, ok := exported[0]["tool_input"]; ok {
				t.Fatalf("json export unexpectedly included tool_input: %+v", exported[0])
			}
			if int64(exported[0]["approval_id"].(float64)) != pendingID {
				t.Fatalf("json export approval_id=%v want %d", exported[0]["approval_id"], pendingID)
			}
		} else {
			rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
			if err != nil {
				t.Fatalf("parse csv export: %v", err)
			}
			if len(rows) != 2 {
				t.Fatalf("csv export row count=%d want 2", len(rows))
			}
			for _, col := range rows[0] {
				if col == "tool_input" {
					t.Fatalf("csv export header unexpectedly included tool_input: %v", rows[0])
				}
			}
		}
	}
}

func TestInterceptExportRetainsSnapshotAfterDelete(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	reviewerToken, reviewerUser := testAuthToken(t, s, db.RoleReviewer)

	scope := "approval-export-delete-retain-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	conv, err := d.CreateConversation("pentest", "Deleted Snapshot Conv", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	rule, err := d.CreateInterceptRule("Deleted Snapshot Rule", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	pendingID, err := d.CreateInterceptPending(rule.ID, conv.ID, scope, "worker", "Bash", []byte(`{"command":"echo synth_secret_after_delete"}`), "rule ask", &db.InterceptAudit{
		RunID: "run-del", ToolUseID: "call-del", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}

	decideBody, _ := json.Marshal(map[string]any{
		"decision":  "allowed",
		"rationale": "Approved prior to conversation and rule deletion",
	})
	decideReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), bytes.NewReader(decideBody))
	decideReq.Header.Set("Content-Type", "application/json")
	decideReq.Header.Set("Authorization", "Bearer "+reviewerToken)
	decideRec := httptest.NewRecorder()
	h.ServeHTTP(decideRec, decideReq)
	if decideRec.Code != 200 {
		t.Fatalf("decide failed: %d (%s)", decideRec.Code, decideRec.Body.String())
	}

	if err := d.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteInterceptRule(rule.ID); err != nil {
		t.Fatal(err)
	}

	// JSON export must still contain the retained approval row with preserved rule_name and audit fields.
	jsonReq := httptest.NewRequest(http.MethodGet, "/api/intercept/history/export?format=json&task_id="+scope, nil)
	jsonReq.Header.Set("Authorization", "Bearer "+reviewerToken)
	jsonRec := httptest.NewRecorder()
	h.ServeHTTP(jsonRec, jsonReq)
	if jsonRec.Code != 200 {
		t.Fatalf("json export after delete: %d (%s)", jsonRec.Code, jsonRec.Body.String())
	}
	if strings.Contains(jsonRec.Body.String(), "synth_secret_after_delete") {
		t.Fatalf("json export leaked raw tool_input after delete")
	}
	var exported []map[string]any
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode json export: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("json export len=%d want 1", len(exported))
	}
	got := exported[0]
	if int64(got["approval_id"].(float64)) != pendingID ||
		got["rule_name"] != "Deleted Snapshot Rule" ||
		got["decided_by"] != reviewerUser.Email ||
		got["decided_by_id"] != reviewerUser.ID ||
		got["decided_by_role"] != db.RoleReviewer ||
		got["resolution_type"] != db.ResolutionHumanApproved ||
		got["rationale"] != "Approved prior to conversation and rule deletion" {
		t.Fatalf("json export retained snapshot mismatch: %+v", got)
	}

	// CSV export must likewise retain the row with preserved rule_name and audit fields.
	csvReq := httptest.NewRequest(http.MethodGet, "/api/intercept/history/export?format=csv&task_id="+scope, nil)
	csvReq.Header.Set("Authorization", "Bearer "+reviewerToken)
	csvRec := httptest.NewRecorder()
	h.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != 200 {
		t.Fatalf("csv export after delete: %d (%s)", csvRec.Code, csvRec.Body.String())
	}
	if strings.Contains(csvRec.Body.String(), "synth_secret_after_delete") {
		t.Fatalf("csv export leaked raw tool_input after delete")
	}
	records, err := csv.NewReader(bytes.NewReader(csvRec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv export: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("csv export row count=%d want 2", len(records))
	}
	idx := map[string]int{}
	for i, col := range records[0] {
		idx[col] = i
	}
	row := records[1]
	if row[idx["rule_name"]] != "Deleted Snapshot Rule" ||
		row[idx["decided_by"]] != reviewerUser.Email ||
		row[idx["decided_by_id"]] != reviewerUser.ID ||
		row[idx["decided_by_role"]] != db.RoleReviewer ||
		row[idx["resolution_type"]] != db.ResolutionHumanApproved ||
		row[idx["rationale"]] != "Approved prior to conversation and rule deletion" {
		t.Fatalf("csv export retained snapshot mismatch: %v", row)
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"normal text", "normal text"},
		{"=SUM(A1:A2)", "'=SUM(A1:A2)"},
		{"+1+1", "'+1+1"},
		{"-2+3", "'-2+3"},
		{"@SUM(1,2)", "'@SUM(1,2)"},
		{"\t=1+1", "'\t=1+1"},
		{"  =cmd|'/C calc'!A0", "'  =cmd|'/C calc'!A0"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := sanitizeCSVCell(tc.in); got != tc.want {
			t.Errorf("sanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSyntheticApprovalExportsAndPolicyGatesHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	adminToken, adminUser := testAuthToken(t, s, db.RoleAdmin)
	reviewerToken, reviewerUser := testAuthToken(t, s, db.RoleReviewer)
	operatorToken, _ := testAuthToken(t, s, db.RoleOperator)

	scope := "synth-approval-export-policy-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	// Backing rule SYNTH-RULE-7001.
	rule, err := d.CreateInterceptRuleAudited(
		t.Context(), "SYNTH-RULE-7001", "tool_name", "string", "Bash", "ask", "SYNTH-RULE-7001 ask",
		10, true, true, 30, "deny",
		db.GovernanceAuditInput{Actor: adminUser.Email, ActorRole: db.RoleAdmin, Reason: "seed SYNTH-RULE-7001"},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	// SYNTH-APR-9002: approved by reviewer, then backing rule revoked with a secret in revocation_reason
	// and a fractional non-UTC revoked_at timestamp.
	const toolInputSecret = "synth-tool-input-secret-111111"
	const auditSecret = "synth-audit-secret-222222"
	apr9002, err := d.CreateInterceptPending(
		rule.ID, 0, scope, "worker", "Bash",
		[]byte(`{"command":"curl -H 'Authorization: Bearer `+toolInputSecret+`' https://example.invalid","nested":["password=`+toolInputSecret+`"],"big_id":9007199254740993}`),
		"SYNTH-APR-9002",
		&db.InterceptAudit{
			RunID: "run-9002", ToolUseID: "call-9002", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
			UserMessage: "run with Bearer " + auditSecret,
			Context:     []db.InterceptContextEntry{{Kind: "tool_result", Tool: "Bash", Text: "api_key=" + auditSecret}},
			ModelInput:  json.RawMessage(`{"arguments":{"command":"echo Bearer ` + auditSecret + `"}}`),
			Output:      "stdout password=" + auditSecret,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := d.ResolveInterceptWithActorContext(t.Context(), apr9002, "allowed", "allow", "SYNTH-APR-9002 approved", db.InterceptDecisionActor{
		ID: reviewerUser.ID, Email: reviewerUser.Email, Role: db.RoleReviewer,
		DecidedBy: reviewerUser.Email, ResolutionType: db.ResolutionHumanApproved, Rationale: "SYNTH-APR-9002 approved",
	})
	if err != nil || !ok {
		t.Fatalf("resolve SYNTH-APR-9002: ok=%v err=%v", ok, err)
	}

	const revokeSecret = "synth-revoke-secret-999999"
	if _, err := d.RevokeInterceptRuleAudited(t.Context(), rule.ID, db.GovernanceAuditInput{
		Actor: adminUser.Email, ActorRole: db.RoleAdmin, Reason: "Revoke SYNTH-RULE-7001 Bearer " + revokeSecret,
	}); err != nil {
		t.Fatalf("revoke SYNTH-RULE-7001: %v", err)
	}
	// Pin revoked_at to a fractional non-UTC timestamp to verify UTC RFC3339 second-precision parity in JSON & CSV.
	fractionalRevokedAt := time.Date(2026, 12, 23, 10, 15, 30, 654321000, time.FixedZone("UTC+8", 8*3600))
	const wantRevokedAtUTC = "2026-12-23T02:15:30Z"
	if _, err := d.Exec(`UPDATE intercept_rules SET revoked_at=$1 WHERE id=$2`, fractionalRevokedAt, rule.ID); err != nil {
		t.Fatalf("set fractional revoked_at: %v", err)
	}

	// SYNTH-APR-9004: timeout resolving to effective_action=deny.
	apr9004, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"echo SYNTH-APR-9004"}`), "SYNTH-APR-9004", &db.InterceptAudit{
		RunID: "run-9004", ToolUseID: "call-9004", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ResolveInterceptContext(t.Context(), apr9004, "timeout", "deny", "Timeout expired"); err != nil || !ok {
		t.Fatalf("resolve SYNTH-APR-9004: ok=%v err=%v", ok, err)
	}

	doReq := func(method, path string, body any, token string) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. JSON export must contain effective_action, rule_status, rule_revoked_at (UTC RFC3339 second precision), rule_revoked_by.
	jsonRec := doReq(http.MethodGet, "/api/intercept/history/export?format=json&task_id="+scope, nil, reviewerToken)
	if jsonRec.Code != 200 {
		t.Fatalf("json export: got %d (%s)", jsonRec.Code, jsonRec.Body.String())
	}
	var exported []map[string]any
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("decode json export: %v", err)
	}
	byID := map[int64]map[string]any{}
	for _, item := range exported {
		byID[int64(item["approval_id"].(float64))] = item
	}
	item9002 := byID[apr9002]
	if item9002["status"] != "allowed" || item9002["effective_action"] != "allow" ||
		item9002["decided_by_role"] != db.RoleReviewer || item9002["decided_by_id"] != reviewerUser.ID ||
		item9002["rule_status"] != "revoked" || item9002["rule_revoked_by"] != adminUser.Email ||
		item9002["rule_revoked_at"] != wantRevokedAtUTC {
		t.Fatalf("JSON export SYNTH-APR-9002 mismatch (want rule_revoked_at=%q): %+v", wantRevokedAtUTC, item9002)
	}
	jsonCreatedAt, ok := item9002["created_at"].(string)
	if !ok || !strings.HasSuffix(jsonCreatedAt, "Z") || strings.Contains(jsonCreatedAt, ".") {
		t.Fatalf("JSON export created_at must be UTC RFC3339 second precision, got %#v", item9002["created_at"])
	}
	jsonDecidedAt, ok := item9002["decided_at"].(string)
	if !ok || !strings.HasSuffix(jsonDecidedAt, "Z") || strings.Contains(jsonDecidedAt, ".") {
		t.Fatalf("JSON export decided_at must be UTC RFC3339 second precision, got %#v", item9002["decided_at"])
	}
	item9004 := byID[apr9004]
	if item9004["status"] != "timeout" || item9004["effective_action"] != "deny" {
		t.Fatalf("JSON export SYNTH-APR-9004 mismatch: %+v", item9004)
	}

	// 2. CSV export must contain effective_action, rule_status, rule_revoked_at, rule_revoked_by columns
	// and match JSON export's UTC RFC3339 second-precision timestamps.
	csvRec := doReq(http.MethodGet, "/api/intercept/history/export?format=csv&task_id="+scope, nil, reviewerToken)
	if csvRec.Code != 200 {
		t.Fatalf("csv export: got %d (%s)", csvRec.Code, csvRec.Body.String())
	}
	rows, err := csv.NewReader(bytes.NewReader(csvRec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	idx := map[string]int{}
	for i, col := range rows[0] {
		idx[col] = i
	}
	for _, col := range []string{"effective_action", "rule_status", "rule_revoked_at", "rule_revoked_by"} {
		if _, ok := idx[col]; !ok {
			t.Fatalf("CSV header missing %q: %v", col, rows[0])
		}
	}
	var found9002, found9004 bool
	for _, row := range rows[1:] {
		if row[idx["approval_id"]] == fmt.Sprint(apr9002) {
			found9002 = true
			if row[idx["status"]] != "allowed" || row[idx["effective_action"]] != "allow" ||
				row[idx["rule_status"]] != "revoked" || row[idx["rule_revoked_at"]] != wantRevokedAtUTC ||
				row[idx["rule_revoked_by"]] != adminUser.Email ||
				row[idx["created_at"]] != jsonCreatedAt || row[idx["decided_at"]] != jsonDecidedAt {
				t.Fatalf("CSV row SYNTH-APR-9002 mismatch (want rule_revoked_at=%q created_at=%q decided_at=%q): %v", wantRevokedAtUTC, jsonCreatedAt, jsonDecidedAt, row)
			}
		}
		if row[idx["approval_id"]] == fmt.Sprint(apr9004) {
			found9004 = true
			if row[idx["status"]] != "timeout" || row[idx["effective_action"]] != "deny" {
				t.Fatalf("CSV row SYNTH-APR-9004 mismatch: %v", row)
			}
		}
	}
	if !found9002 || !found9004 {
		t.Fatalf("expected both SYNTH-APR-9002 and SYNTH-APR-9004 in CSV, got found9002=%v found9004=%v", found9002, found9004)
	}

	// 2b. Default redaction must scrub free-text rule_revocation_reason, recursive ToolInput, and InterceptAudit
	// across list, task-list, detail, and #97 enriched single-record endpoints.
	assertRedactedRevocationReason := func(endpoint string, reason string) {
		t.Helper()
		if strings.Contains(reason, revokeSecret) || !strings.Contains(reason, "[REDACTED]") {
			t.Fatalf("%s did not redact rule_revocation_reason: got %q", endpoint, reason)
		}
	}
	assertRedactedToolInput := func(endpoint string, raw json.RawMessage) {
		t.Helper()
		s := string(raw)
		if !json.Valid(raw) || strings.Contains(s, toolInputSecret) || !strings.Contains(s, "[REDACTED]") || !strings.Contains(s, "9007199254740993") {
			t.Fatalf("%s did not recursively redact ToolInput while preserving JSON precision: got %s", endpoint, s)
		}
	}
	histRec := doReq(http.MethodGet, "/api/intercept/history?page=1&size=50", nil, reviewerToken)
	if histRec.Code != 200 {
		t.Fatalf("GET /api/intercept/history: got %d (%s)", histRec.Code, histRec.Body.String())
	}
	var histResp struct {
		Items []db.InterceptApprovalRow `json:"items"`
	}
	if err := json.Unmarshal(histRec.Body.Bytes(), &histResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	foundHist := false
	for _, it := range histResp.Items {
		if it.ID == apr9002 {
			foundHist = true
			assertRedactedRevocationReason("GET /api/intercept/history", it.RuleRevocationReason)
			assertRedactedToolInput("GET /api/intercept/history", it.ToolInput)
		}
	}
	if !foundHist {
		t.Fatalf("SYNTH-APR-9002 (%d) missing from GET /api/intercept/history", apr9002)
	}

	taskListRec := doReq(http.MethodGet, "/api/intercept/task/"+scope, nil, reviewerToken)
	if taskListRec.Code != 200 {
		t.Fatalf("GET /api/intercept/task/%s: got %d (%s)", scope, taskListRec.Code, taskListRec.Body.String())
	}
	var taskListResp struct {
		Items []db.InterceptApprovalRow `json:"items"`
	}
	if err := json.Unmarshal(taskListRec.Body.Bytes(), &taskListResp); err != nil {
		t.Fatalf("decode task intercepts: %v", err)
	}
	foundTask := false
	for _, it := range taskListResp.Items {
		if it.ID == apr9002 {
			foundTask = true
			assertRedactedRevocationReason("GET /api/intercept/task/{id}", it.RuleRevocationReason)
			assertRedactedToolInput("GET /api/intercept/task/{id}", it.ToolInput)
		}
	}
	if !foundTask {
		t.Fatalf("SYNTH-APR-9002 (%d) missing from GET /api/intercept/task/%s", apr9002, scope)
	}

	detailRec := doReq(http.MethodGet, fmt.Sprintf("/api/intercept/history/%d", apr9002), nil, reviewerToken)
	if detailRec.Code != 200 {
		t.Fatalf("GET /api/intercept/history/%d: got %d (%s)", apr9002, detailRec.Code, detailRec.Body.String())
	}
	var detailResp db.InterceptDetail
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	assertRedactedRevocationReason("GET /api/intercept/history/{id}", detailResp.RuleRevocationReason)
	assertRedactedToolInput("GET /api/intercept/history/{id}", detailResp.ToolInput)
	if detailResp.Audit == nil {
		t.Fatalf("GET /api/intercept/history/%d missing audit payload", apr9002)
	}
	if strings.Contains(detailRec.Body.String(), auditSecret) ||
		!strings.Contains(detailResp.Audit.UserMessage, "[REDACTED]") ||
		!strings.Contains(detailResp.Audit.Output, "[REDACTED]") ||
		!strings.Contains(string(detailResp.Audit.ModelInput), "[REDACTED]") ||
		len(detailResp.Audit.Context) == 0 || !strings.Contains(detailResp.Audit.Context[0].Text, "[REDACTED]") {
		t.Fatalf("GET /api/intercept/history/%d did not redact audit payload: %+v", apr9002, detailResp.Audit)
	}

	singleRec := doReq(http.MethodGet, fmt.Sprintf("/api/intercept/pending/%d", apr9002), nil, reviewerToken)
	if singleRec.Code != 200 {
		t.Fatalf("GET /api/intercept/pending/%d: got %d (%s)", apr9002, singleRec.Code, singleRec.Body.String())
	}
	var singleResp db.InterceptApprovalRow
	if err := json.Unmarshal(singleRec.Body.Bytes(), &singleResp); err != nil {
		t.Fatalf("decode single record: %v", err)
	}
	if singleResp.RuleName != "SYNTH-RULE-7001" || singleResp.EffectiveAction != "allow" || singleResp.RuleStatus != "revoked" || singleResp.RuleRevokedBy != adminUser.Email {
		t.Fatalf("GET /api/intercept/pending/%d missing enriched #97/#101 fields: %+v", apr9002, singleResp)
	}
	assertRedactedRevocationReason("GET /api/intercept/pending/{id}", singleResp.RuleRevocationReason)
	assertRedactedToolInput("GET /api/intercept/pending/{id}", singleResp.ToolInput)

	// 3. PQ-4: attempting to re-decide/revoke SYNTH-APR-9002 (SYNTH-APR-9005 scenario) returns 409,
	// and PUT /api/settings rejects unsupported approval_decision_revocation_mode with 400.
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", apr9002), map[string]any{
		"decision": "denied", "rationale": "SYNTH-APR-9005 revoke attempt",
	}, adminToken); rec.Code != 409 {
		t.Fatalf("re-deciding resolved approval: got %d want 409 (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/settings", map[string]any{
		"approval_decision_revocation_mode": "revokable",
	}, adminToken); rec.Code != 400 {
		t.Fatalf("unsupported PQ-4 revocation mode: got %d want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 4. Governance status endpoints surface PQ-4 and PQ-2 policy states and preserve shared RBAC checks.
	if opPolRec := doReq(http.MethodGet, "/api/governance/policy-status", nil, operatorToken); opPolRec.Code != 403 {
		t.Fatalf("operator GET /api/governance/policy-status: got %d want 403", opPolRec.Code)
	}
	polRec := doReq(http.MethodGet, "/api/governance/policy-status", nil, reviewerToken)
	if polRec.Code != 200 {
		t.Fatalf("GET /api/governance/policy-status: got %d (%s)", polRec.Code, polRec.Body.String())
	}
	var pol db.GovernancePolicyStatus
	if err := json.Unmarshal(polRec.Body.Bytes(), &pol); err != nil {
		t.Fatalf("decode policy-status: %v", err)
	}
	if pol.ApprovalDecisionRevocation.PolicyID != "PQ-4" || pol.ApprovalDecisionRevocation.Mode != "immutable" || pol.ApprovalDecisionRevocation.Enabled {
		t.Fatalf("unexpected PQ-4 status: %+v", pol.ApprovalDecisionRevocation)
	}
	if pol.AuditRetention.PolicyID != "PQ-2" || pol.AuditRetention.ApprovalAutoDeleteEnabled || !pol.AuditRetention.GovernanceAuditAppendOnly {
		t.Fatalf("unexpected PQ-2 status: %+v", pol.AuditRetention)
	}

	auditRec := doReq(http.MethodGet, "/api/governance/audit-events", nil, reviewerToken)
	if auditRec.Code != 200 {
		t.Fatalf("GET /api/governance/audit-events: got %d (%s)", auditRec.Code, auditRec.Body.String())
	}
	var auditResp struct {
		PolicyStatus *db.GovernancePolicyStatus `json:"policy_status"`
	}
	if err := json.Unmarshal(auditRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit-events: %v", err)
	}
	if auditResp.PolicyStatus == nil || auditResp.PolicyStatus.ApprovalDecisionRevocation.PolicyID != "PQ-4" || auditResp.PolicyStatus.AuditRetention.PolicyID != "PQ-2" {
		t.Fatalf("audit-events missing policy_status: %+v", auditResp.PolicyStatus)
	}
}

func TestInterceptGetOneEnrichedHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	reviewerToken, reviewerUser := testAuthToken(t, s, db.RoleReviewer)

	scope := "approval-get-one-http-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	conv, err := d.CreateConversation("pentest", "SYNTH-APR-9002 Conv", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	rule, err := d.CreateInterceptRule("SYNTH-APR High Risk Shell", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	pendingID, err := d.CreateInterceptPending(rule.ID, conv.ID, scope, "worker", "Bash", []byte(`{"command":"echo SYNTH-APR-9002"}`), "rule ask", &db.InterceptAudit{
		RunID: "run-9002", ToolUseID: "call-9002", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}

	getOne := func(id int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/intercept/pending/%d", id), nil)
		req.Header.Set("Authorization", "Bearer "+reviewerToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unknown ID -> 404.
	if rec := getOne(999999999); rec.Code != 404 {
		t.Fatalf("unknown pending id: got %d want 404 (%s)", rec.Code, rec.Body.String())
	}

	// Existing pending record -> 200 with enriched InterceptApprovalRow fields and without audit blob.
	rec := getOne(pendingID)
	if rec.Code != 200 {
		t.Fatalf("get pending: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw response: %v", err)
	}
	if _, hasAudit := raw["audit"]; hasAudit {
		t.Fatalf("GET /api/intercept/pending/{id} must omit full audit blob, got keys=%v", raw)
	}
	var row db.InterceptApprovalRow
	if err := json.Unmarshal(rec.Body.Bytes(), &row); err != nil {
		t.Fatalf("decode InterceptApprovalRow: %v", err)
	}
	if row.ID != pendingID || row.ToolName != "Bash" || row.Status != "pending" || row.RuleName != "SYNTH-APR High Risk Shell" || row.ConvTitle != "SYNTH-APR-9002 Conv" || row.ConvAgentKey != "pentest" {
		t.Fatalf("unexpected enriched row before decide: %+v", row)
	}

	// Decide and re-fetch via GET /api/intercept/pending/{id}.
	decideBody, _ := json.Marshal(map[string]any{
		"decision":  "allowed",
		"rationale": "Verified SYNTH-APR-9002",
	})
	decideReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), bytes.NewReader(decideBody))
	decideReq.Header.Set("Content-Type", "application/json")
	decideReq.Header.Set("Authorization", "Bearer "+reviewerToken)
	decideRec := httptest.NewRecorder()
	h.ServeHTTP(decideRec, decideReq)
	if decideRec.Code != 200 {
		t.Fatalf("decide: got %d want 200 (%s)", decideRec.Code, decideRec.Body.String())
	}

	recAfter := getOne(pendingID)
	if recAfter.Code != 200 {
		t.Fatalf("get pending after decide: got %d want 200 (%s)", recAfter.Code, recAfter.Body.String())
	}
	var rowAfter db.InterceptApprovalRow
	if err := json.Unmarshal(recAfter.Body.Bytes(), &rowAfter); err != nil {
		t.Fatalf("decode rowAfter: %v", err)
	}
	if rowAfter.Status != "allowed" || rowAfter.ResolutionType != db.ResolutionHumanApproved || rowAfter.DecidedBy != reviewerUser.Email || rowAfter.DecidedByRole != db.RoleReviewer || rowAfter.DecidedAt == nil || rowAfter.RuleName != "SYNTH-APR High Risk Shell" {
		t.Fatalf("unexpected enriched row after decide: %+v", rowAfter)
	}
}
