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
