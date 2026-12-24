package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestParseRawHTTPRequest(t *testing.T) {
	raw := "POST /api/v1/orders HTTP/1.1\nHost: shop.example.com\nContent-Type: application/json\nContent-Length: 999\n\n{\"item\":1}"
	parsed, err := parseRawHTTPRequest(raw, "shop.example.com", true)
	if err != nil {
		t.Fatalf("parseRawHTTPRequest: %v", err)
	}
	if parsed.Method != "POST" || parsed.Target != "/api/v1/orders" {
		t.Fatalf("unexpected method/target: %s %s", parsed.Method, parsed.Target)
	}
	if got := parsed.Headers.Get("Content-Length"); got != "10" {
		t.Fatalf("expected auto Content-Length=10, got %q", got)
	}
	if !strings.Contains(parsed.NormalizedRaw, "Content-Length: 10\r\n") {
		t.Fatalf("expected normalized raw to contain updated Content-Length: %q", parsed.NormalizedRaw)
	}

	// Invalid syntax returns clear error.
	if _, err := parseRawHTTPRequest("NOT_A_VALID_LINE", "shop.example.com", true); err == nil {
		t.Fatalf("expected error for malformed request line")
	}
	if _, err := parseRawHTTPRequest("GET / HTTP/1.1\nBadHeaderWithoutColon\n\n", "shop.example.com", true); err == nil {
		t.Fatalf("expected error for malformed header")
	}
}

func TestRepeaterEndToEndReplaySafetyAuditAndBindPG(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	tr, err := traffic.Open(dataDir+"/traffic", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	m.mu.Lock()
	m.traffic = tr
	m.mu.Unlock()

	srv := New(t.Context(), m, dataDir)
	h := srv.Handler()
	tok, _ := testAuthToken(t, srv, db.RoleOperator)
	reviewerTok, _ := testAuthToken(t, srv, db.RoleReviewer)

	reqJSON := func(token, method, path string, body any) (int, string) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}

	// Start a local target HTTP server to replay against.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Replay-Test", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"method":%q,"path":%q,"body":%q}`, r.Method, r.URL.RequestURI(), string(body))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	targetPort, _ := strconv.Atoi(targetURL.Port())

	// 1. Reviewer cannot create or send repeater tabs (403).
	code, _ := reqJSON(reviewerTok, "POST", "/api/traffic/repeater/tabs", map[string]any{
		"name": "forbidden",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for reviewer POST /api/traffic/repeater/tabs, got %d", code)
	}

	// 2. Operator creates a repeater tab.
	code, raw := reqJSON(tok, "POST", "/api/traffic/repeater/tabs", map[string]any{
		"name":        "Test Replay",
		"method":      "POST",
		"scheme":      "http",
		"host":        targetURL.Hostname(),
		"port":        targetPort,
		"raw_request": fmt.Sprintf("POST /echo?x=1 HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n\r\n{\"a\":1}", targetURL.Host),
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /api/traffic/repeater/tabs: %d %s", code, raw)
	}
	var tab db.RepeaterTab
	if err := json.Unmarshal([]byte(raw), &tab); err != nil {
		t.Fatalf("unmarshal tab: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, tab.ID)
	})

	// 3. Sending to loopback without confirm_private_target returns 409 requiring confirmation.
	sendPath := fmt.Sprintf("/api/traffic/repeater/tabs/%d/send", tab.ID)
	code, raw = reqJSON(tok, "POST", sendPath, map[string]any{
		"confirm_private_target": false,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for unconfirmed loopback target, got %d %s", code, raw)
	}
	var confirmResp struct {
		RequiresConfirmation bool `json:"requires_confirmation"`
	}
	if err := json.Unmarshal([]byte(raw), &confirmResp); err != nil || !confirmResp.RequiresConfirmation {
		t.Fatalf("expected requires_confirmation=true, got %s", raw)
	}

	// 4. Sending with confirm_private_target=true executes live request, records traffic, appends history, and writes audit log.
	code, raw = reqJSON(tok, "POST", sendPath, map[string]any{
		"confirm_private_target": true,
		"record_traffic":         true,
		"reason":                 "verify replay endpoint",
	})
	if code != http.StatusOK {
		t.Fatalf("POST send with confirm: %d %s", code, raw)
	}
	var sendResp struct {
		Entry db.RepeaterHistoryEntry `json:"entry"`
		Tab   db.RepeaterTab          `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &sendResp); err != nil {
		t.Fatalf("unmarshal sendResp: %v", err)
	}
	if sendResp.Entry.Status != 200 || sendResp.Entry.Seq != 1 || sendResp.Entry.RecordedTrafficID == "" {
		t.Fatalf("unexpected send entry: %+v", sendResp.Entry)
	}
	if !strings.Contains(sendResp.Entry.RawResponse, `"path":"/echo?x=1"`) {
		t.Fatalf("expected echoed body in raw_response, got: %s", sendResp.Entry.RawResponse)
	}

	// Verify audit event was written.
	var auditCount int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM governance_audit_events WHERE resource_type = 'traffic_repeater' AND resource_id = $1 AND action = 'replay'`, strconv.FormatInt(tab.ID, 10)).Scan(&auditCount); err != nil {
		t.Fatalf("query audit count: %v", err)
	}
	if auditCount < 1 {
		t.Fatalf("expected at least 1 governance_audit_events row for repeater replay, got %d", auditCount)
	}

	// 5. Create another tab from the recorded traffic exchange (from-traffic).
	code, raw = reqJSON(tok, "POST", "/api/traffic/repeater/from-traffic", map[string]any{
		"traffic_id": sendResp.Entry.RecordedTrafficID,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST from-traffic: %d %s", code, raw)
	}
	var fromTrafficResp struct {
		Tab db.RepeaterTab `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &fromTrafficResp); err != nil {
		t.Fatalf("unmarshal fromTrafficResp: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, fromTrafficResp.Tab.ID)
	})
	if !strings.Contains(fromTrafficResp.Tab.RawRequest, `{"a":1}`) {
		t.Fatalf("expected from-traffic tab to contain request body, got: %s", fromTrafficResp.Tab.RawRequest)
	}

	// 6. Bind replay history entry to a finding.
	task, err := m.CreateTask("repeater-bind-test", "test", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	taskNumID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, taskNumID)
	})
	dbTask, err := m.pg.GetTask(taskNumID)
	if err != nil || dbTask == nil {
		t.Fatalf("GetTask: %v", err)
	}
	recorded, err := srv.evidenceStore().Record(t.Context(), db.RecordFindingInput{
		TaskID:        dbTask.ID,
		ExplorationID: dbTask.ExplorationID,
		VulnClass:     "IDOR",
		Name:          "Repeater Test Finding",
		Severity:      "high",
		Summary:       "test summary",
	}, nil)
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	bindPath := fmt.Sprintf("/api/traffic/repeater/history/%d/bind-finding", sendResp.Entry.ID)
	code, raw = reqJSON(tok, "POST", bindPath, map[string]any{
		"finding_id": strconv.FormatInt(recorded.FindingID, 10),
		"role":       "verification",
		"note":       "replayed verification",
	})
	if code != http.StatusOK {
		t.Fatalf("POST bind-finding: %d %s", code, raw)
	}
	var ft db.FindingTraffic
	if err := json.Unmarshal([]byte(raw), &ft); err != nil {
		t.Fatalf("unmarshal FindingTraffic: %v", err)
	}
	if len(ft.Bindings) != 1 || ft.Bindings[0].Role != "verification" {
		t.Fatalf("expected 1 verification binding, got %+v", ft.Bindings)
	}

	// 7. Create a repeater tab back from the bound finding evidence (from-evidence).
	code, raw = reqJSON(tok, "POST", "/api/traffic/repeater/from-evidence", map[string]any{
		"finding_id": strconv.FormatInt(recorded.FindingID, 10),
		"binding_id": strconv.FormatInt(ft.Bindings[0].ID, 10),
	})
	if code != http.StatusCreated {
		t.Fatalf("POST from-evidence: %d %s", code, raw)
	}
	var fromEvResp struct {
		Tab db.RepeaterTab `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &fromEvResp); err != nil {
		t.Fatalf("unmarshal fromEvResp: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, fromEvResp.Tab.ID)
	})
	if !strings.Contains(fromEvResp.Tab.RawRequest, `{"a":1}`) {
		t.Fatalf("expected from-evidence tab to contain request body, got: %s", fromEvResp.Tab.RawRequest)
	}
}
