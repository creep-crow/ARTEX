package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestProxyRewriteAPIAndLiveReload(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	// Start upstream echo server.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "auth=%s", r.Header.Get("Authorization"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	// Start live embedded MITM proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, dErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	m := &Manager{pg: pg, assets: pg.Assets(), traffic: tr, tasks: map[string]*Task{}}
	srv := &Server{m: m}

	// 1. Validation errors return 400 before persisting.
	badBodies := []string{
		`{"name":"no scope","scope_type":"exact_host","scope_pattern":"","section":"request_header","action":"set","match_key":"Authorization","replace_value":"SYNTHETIC_BAD_SCOPE_001"}`,
		`{"name":"bad regex","scope_type":"url_regex","scope_pattern":"[invalid(","section":"request_header","action":"set","match_key":"Authorization","replace_value":"SYNTHETIC_BAD_REGEX_001"}`,
	}
	for i, body := range badBodies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", strings.NewReader(body))
		srv.trafficCreateRewriteRule(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("badBodies[%d]: expected 400, got %d", i, rec.Code)
		}
	}

	// 2. Create valid global rule via API -> automatically reloads running proxy.
	const syntheticLiveToken = "SYNTHETIC_LIVE_RELOAD_TOKEN_001"
	createPayload, _ := json.Marshal(map[string]any{
		"name":          "API Auth",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": upstreamURL.Host,
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
		"replace_value": syntheticLiveToken,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(createPayload))
	srv.trafficCreateRewriteRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create rule status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), syntheticLiveToken) {
		t.Fatalf("create response leaked synthetic credential placeholder")
	}
	var created proxyRewriteRuleResp
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(created.ID)
		_ = m.ReloadProxyRewriteRules()
	})

	// Check settingsPayload reports active_rewrite_rules >= 1.
	settings := srv.settingsPayload()
	if activeCount, _ := settings["active_rewrite_rules"].(int); activeCount < 1 {
		t.Fatalf("settingsPayload active_rewrite_rules = %v, want >= 1", settings["active_rewrite_rules"])
	}

	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// Request through proxy immediately receives the injected header.
	resp, err := client.Get(upstream.URL + "/check")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(gotBody) != "auth="+syntheticLiveToken {
		t.Fatalf("proxied response did not match expected synthetic header injection (len=%d)", len(gotBody))
	}

	// 3. Toggle rule off via API -> stops rewriting immediately without restart.
	toggleRec := httptest.NewRecorder()
	toggleReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/toggle", created.ID), strings.NewReader(`{"enabled":false}`))
	toggleReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficToggleRewriteRule(toggleRec, toggleReq)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle status = %d, want 200", toggleRec.Code)
	}

	resp2, err := client.Get(upstream.URL + "/check")
	if err != nil {
		t.Fatalf("client.Get after toggle: %v", err)
	}
	gotBody2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(gotBody2) != "auth=" {
		t.Fatalf("after toggle off, proxied header was still present (len=%d)", len(gotBody2))
	}
}

func TestTaskProxyRewriteAPIAndIsolation(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hdr=%s", r.Header.Get("X-Task-Rewrite"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, dErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	m := &Manager{pg: pg, assets: pg.Assets(), traffic: tr, tasks: map[string]*Task{}}
	srv := &Server{m: m}

	task, err := pg.CreateTaskWithOptions("task rewrite api test", "verify task rewrite endpoints", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		_ = m.ReloadProxyRewriteRules()
	})
	taskIDStr := fmt.Sprintf("%d", task.ID)

	// Create a global rule to verify cross-scope isolation.
	globalRule, err := pg.CreateGlobalProxyRewriteRule(db.ProxyRewriteRuleInput{
		Name:         "Global Isolation Rule",
		Priority:     50,
		Enabled:      true,
		ScopeType:    "exact_host",
		ScopePattern: "global-only.example.test",
		Section:      "request_header",
		Action:       "set",
		MatchKey:     "X-Global",
		MatchMode:    "string",
		ReplaceValue: "1",
	})
	if err != nil {
		t.Fatalf("CreateGlobalProxyRewriteRule: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(globalRule.ID)
		_ = m.ReloadProxyRewriteRules()
	})

	// 1. Invalid path IDs return 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/0/rewrite-rules", strings.NewReader(`{}`))
	req.SetPathValue("id", "0")
	srv.taskCreateRewriteRule(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad task id status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/tasks/%d/rewrite-rules/0", task.ID), nil)
	req.SetPathValue("id", taskIDStr)
	req.SetPathValue("rid", "0")
	srv.taskDeleteRewriteRule(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad rule id status = %d, want 400", rec.Code)
	}

	// 2. Empty list normalizes nil slice to [].
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), nil)
	req.SetPathValue("id", taskIDStr)
	srv.taskListRewriteRules(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list empty status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"rules":[]`) {
		t.Fatalf("expected empty JSON array in list response, got %s", rec.Body.String())
	}

	// 3. Create two task-scoped rules -> automatically reloads running proxy.
	createRule := func(name string, prio int, val string) proxyRewriteRuleResp {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"name":          name,
			"priority":      prio,
			"enabled":       true,
			"scope_type":    "exact_host",
			"scope_pattern": upstreamURL.Host,
			"section":       "request_header",
			"action":        "set",
			"match_key":     "X-Task-Rewrite",
			"match_mode":    "string",
			"replace_value": val,
		})
		rRec := httptest.NewRecorder()
		rReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), bytes.NewReader(payload))
		rReq.SetPathValue("id", taskIDStr)
		srv.taskCreateRewriteRule(rRec, rReq)
		if rRec.Code != http.StatusOK {
			t.Fatalf("taskCreateRewriteRule(%s) status = %d, want 200", name, rRec.Code)
		}
		var out proxyRewriteRuleResp
		if err := json.Unmarshal(rRec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal created task rule: %v", err)
		}
		if out.TaskID == nil || *out.TaskID != task.ID {
			t.Fatalf("created task rule TaskID = %v, want %d", out.TaskID, task.ID)
		}
		return out
	}

	r1 := createRule("Task Rule 1", 10, "v1")
	r2 := createRule("Task Rule 2", 20, "v2")

	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	fetchEcho := func() string {
		t.Helper()
		resp, err := client.Get(upstream.URL + "/check")
		if err != nil {
			t.Fatalf("client.Get: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}
	// r2 (prio 20) runs after r1 (prio 10) and overwrites header to v2.
	if got := fetchEcho(); got != "hdr=v2" {
		t.Fatalf("proxied response after create = %q, want %q", got, "hdr=v2")
	}

	// 4. Reorder task rules -> [r2, r1] puts r1 last, so proxied header becomes v1.
	reorderBody, _ := json.Marshal(map[string]any{"ids": []int64{r2.ID, r1.ID}})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/reorder", task.ID), bytes.NewReader(reorderBody))
	req.SetPathValue("id", taskIDStr)
	srv.taskReorderRewriteRules(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("taskReorderRewriteRules status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var reorderResp struct {
		OK    bool                   `json:"ok"`
		Rules []proxyRewriteRuleResp `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reorderResp); err != nil {
		t.Fatalf("unmarshal reorderResp: %v", err)
	}
	if !reorderResp.OK || len(reorderResp.Rules) != 2 || reorderResp.Rules[0].ID != r2.ID || reorderResp.Rules[1].ID != r1.ID {
		t.Fatalf("unexpected reorder response: %+v", reorderResp)
	}
	if got := fetchEcho(); got != "hdr=v1" {
		t.Fatalf("proxied response after reorder = %q, want %q", got, "hdr=v1")
	}

	// 5. Update task rule r1 -> live proxy serves updated value.
	updateBody, _ := json.Marshal(map[string]any{
		"name":          "Task Rule 1 Updated",
		"priority":      20,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": upstreamURL.Host,
		"section":       "request_header",
		"action":        "set",
		"match_key":     "X-Task-Rewrite",
		"match_mode":    "string",
		"replace_value": "v1-updated",
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, r1.ID), bytes.NewReader(updateBody))
	req.SetPathValue("id", taskIDStr)
	req.SetPathValue("rid", fmt.Sprintf("%d", r1.ID))
	srv.taskUpdateRewriteRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("taskUpdateRewriteRule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := fetchEcho(); got != "hdr=v1-updated" {
		t.Fatalf("proxied response after update = %q, want %q", got, "hdr=v1-updated")
	}

	// 6. Cross-scope mutations return 404 and do not affect the other scope.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, globalRule.ID), bytes.NewReader(updateBody))
	req.SetPathValue("id", taskIDStr)
	req.SetPathValue("rid", fmt.Sprintf("%d", globalRule.ID))
	srv.taskUpdateRewriteRule(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("task update on global rule status = %d, want 404", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/traffic/rewrite-rules/%d", r1.ID), nil)
	req.SetPathValue("id", fmt.Sprintf("%d", r1.ID))
	srv.trafficDeleteRewriteRule(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("global delete on task rule status = %d, want 404", rec.Code)
	}

	// 7. Toggle r1 off -> proxy falls back to r2 (v2).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d/toggle", task.ID, r1.ID), strings.NewReader(`{"enabled":false}`))
	req.SetPathValue("id", taskIDStr)
	req.SetPathValue("rid", fmt.Sprintf("%d", r1.ID))
	srv.taskToggleRewriteRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("taskToggleRewriteRule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := fetchEcho(); got != "hdr=v2" {
		t.Fatalf("proxied response after toggle off r1 = %q, want %q", got, "hdr=v2")
	}

	// 8. Delete r1 and r2 -> proxy stops rewriting; second delete returns 404.
	for _, rid := range []int64{r1.ID, r2.ID} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, rid), nil)
		req.SetPathValue("id", taskIDStr)
		req.SetPathValue("rid", fmt.Sprintf("%d", rid))
		srv.taskDeleteRewriteRule(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("taskDeleteRewriteRule(%d) status = %d, body = %s", rid, rec.Code, rec.Body.String())
		}
	}
	if got := fetchEcho(); got != "hdr=" {
		t.Fatalf("proxied response after deleting all task rules = %q, want %q", got, "hdr=")
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, r1.ID), nil)
	req.SetPathValue("id", taskIDStr)
	req.SetPathValue("rid", fmt.Sprintf("%d", r1.ID))
	srv.taskDeleteRewriteRule(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want 404", rec.Code)
	}
}

func TestProxyRewriteCredentialProtection(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	m := &Manager{pg: pg, assets: pg.Assets(), traffic: tr, tasks: map[string]*Task{}}
	srv := &Server{m: m}

	const (
		syntheticGlobalToken   = "SYNTHETIC_GLOBAL_TOKEN_ALPHA_001"
		syntheticTaskOld       = "SYNTHETIC_TASK_OLD_SID_001="
		syntheticTaskNew       = "SYNTHETIC_TASK_NEW_SID_002="
		syntheticLegacyGlobal  = "SYNTHETIC_LEGACY_GLOBAL_REMOVE_001"
		syntheticLegacyTaskOld = "SYNTHETIC_LEGACY_TASK_REMOVE_OLD_001"
		syntheticLegacyTaskNew = "SYNTHETIC_LEGACY_TASK_REMOVE_NEW_001"
	)

	assertNoSecretLeak := func(label, body string, secrets ...string) {
		t.Helper()
		for i, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Fatalf("%s leaked synthetic secret #%d in HTTP response body", label, i+1)
			}
		}
	}

	// 1. Global scope: create, list, reorder redact plaintext; reveal returns stored value with Cache-Control: no-store.
	createBody, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Global Auth",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
		"replace_value": syntheticGlobalToken,
	})
	rec := httptest.NewRecorder()
	srv.trafficCreateRewriteRule(rec, httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(createBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("create global rule status = %d, want 200", rec.Code)
	}
	assertNoSecretLeak("global create", rec.Body.String(), syntheticGlobalToken)
	var created proxyRewriteRuleResp
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created global rule: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(created.ID)
		_ = m.ReloadProxyRewriteRules()
	})
	if !created.Sensitive || !created.HasReplaceValue || created.ReplaceValue != "" || created.MaskedSummary != "Authorization: ••••••••" {
		t.Fatalf("global create redaction mismatch: id=%d sensitive=%v hasReplace=%v replaceEmpty=%v maskedSummary=%q",
			created.ID, created.Sensitive, created.HasReplaceValue, created.ReplaceValue == "", created.MaskedSummary)
	}

	listRec := httptest.NewRecorder()
	srv.trafficListRewriteRules(listRec, httptest.NewRequest(http.MethodGet, "/api/traffic/rewrite-rules", nil))
	if listRec.Code != http.StatusOK {
		t.Fatalf("list global rules status = %d, want 200", listRec.Code)
	}
	assertNoSecretLeak("global list", listRec.Body.String(), syntheticGlobalToken)
	var listResp struct {
		Rules []proxyRewriteRuleResp `json:"rules"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal global list: %v", err)
	}
	var found *proxyRewriteRuleResp
	for i := range listResp.Rules {
		if listResp.Rules[i].ID == created.ID {
			found = &listResp.Rules[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("created global rule id=%d missing from global list", created.ID)
	}
	if !found.Sensitive || !found.HasReplaceValue || found.ReplaceValue != "" || found.MaskedSummary != "Authorization: ••••••••" {
		t.Fatalf("global list redaction mismatch: id=%d sensitive=%v hasReplace=%v replaceEmpty=%v maskedSummary=%q",
			found.ID, found.Sensitive, found.HasReplaceValue, found.ReplaceValue == "", found.MaskedSummary)
	}

	reorderBody, _ := json.Marshal(map[string]any{"ids": []int64{created.ID}})
	reorderRec := httptest.NewRecorder()
	srv.trafficReorderRewriteRules(reorderRec, httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules/reorder", bytes.NewReader(reorderBody)))
	if reorderRec.Code != http.StatusOK {
		t.Fatalf("reorder global rules status = %d, want 200", reorderRec.Code)
	}
	assertNoSecretLeak("global reorder", reorderRec.Body.String(), syntheticGlobalToken)

	// Invalid global reveal ID returns 400; valid global reveal returns stored value with Cache-Control: no-store.
	badRevealRec := httptest.NewRecorder()
	badRevealReq := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules/0/reveal", nil)
	badRevealReq.SetPathValue("id", "0")
	srv.trafficRevealRewriteRule(badRevealRec, badRevealReq)
	if badRevealRec.Code != http.StatusBadRequest {
		t.Fatalf("bad global reveal id status = %d, want 400", badRevealRec.Code)
	}

	revealRec := httptest.NewRecorder()
	revealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/reveal", created.ID), nil)
	revealReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficRevealRewriteRule(revealRec, revealReq)
	if revealRec.Code != http.StatusOK {
		t.Fatalf("global reveal status = %d, want 200", revealRec.Code)
	}
	if cc := revealRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("global reveal Cache-Control = %q, want no-store", cc)
	}
	var revealed struct {
		ID           int64  `json:"id"`
		MatchPattern string `json:"match_pattern"`
		ReplaceValue string `json:"replace_value"`
	}
	if err := json.Unmarshal(revealRec.Body.Bytes(), &revealed); err != nil {
		t.Fatalf("unmarshal global reveal: %v", err)
	}
	if revealed.ID != created.ID || revealed.ReplaceValue != syntheticGlobalToken {
		t.Fatalf("global reveal mismatch: id=%d valueMatched=%v", revealed.ID, revealed.ReplaceValue == syntheticGlobalToken)
	}

	// 2. Partial update omitting replace_value while keeping sensitive key preserves stored secret and redacts response.
	updateOtherFields, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Global Auth Renamed",
		"priority":      20,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth2.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
	})
	updRec := httptest.NewRecorder()
	updReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/traffic/rewrite-rules/%d", created.ID), bytes.NewReader(updateOtherFields))
	updReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficUpdateRewriteRule(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("global partial update status = %d, want 200", updRec.Code)
	}
	assertNoSecretLeak("global partial update", updRec.Body.String(), syntheticGlobalToken)
	stored, err := pg.GetGlobalProxyRewriteRule(created.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule: %v", err)
	}
	if stored.Name != "Synthetic Global Auth Renamed" || stored.ReplaceValue != syntheticGlobalToken {
		t.Fatalf("global partial update did not preserve secret: name=%q valuePreserved=%v",
			stored.Name, stored.ReplaceValue == syntheticGlobalToken)
	}

	// 3. Renaming key from sensitive (Authorization) to non-sensitive (X-Custom-Tag) while omitting replace_value
	// must NOT carry over or expose the previous secret.
	renameToPlain, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Global Downgrade Check",
		"priority":      20,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth2.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "X-Custom-Tag",
		"match_mode":    "string",
	})
	downgradeRec := httptest.NewRecorder()
	downgradeReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/traffic/rewrite-rules/%d", created.ID), bytes.NewReader(renameToPlain))
	downgradeReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficUpdateRewriteRule(downgradeRec, downgradeReq)
	if downgradeRec.Code != http.StatusOK {
		t.Fatalf("global key rename status = %d, want 200", downgradeRec.Code)
	}
	assertNoSecretLeak("global sensitive-to-plain rename", downgradeRec.Body.String(), syntheticGlobalToken)
	storedAfterRename, err := pg.GetGlobalProxyRewriteRule(created.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule after rename: %v", err)
	}
	if storedAfterRename.ReplaceValue != "" {
		t.Fatalf("sensitive-to-plain key rename unexpectedly retained prior secret in DB")
	}

	// 4. Switching action to remove clears unused sensitive fields even if stale values are sent.
	switchToRemove, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Global Auth Remove",
		"priority":      20,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth2.example.test",
		"section":       "request_header",
		"action":        "remove",
		"match_key":     "Authorization",
		"match_mode":    "regex",
		"match_pattern": syntheticTaskOld,
		"replace_value": syntheticGlobalToken,
	})
	remRec := httptest.NewRecorder()
	remReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/traffic/rewrite-rules/%d", created.ID), bytes.NewReader(switchToRemove))
	remReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficUpdateRewriteRule(remRec, remReq)
	if remRec.Code != http.StatusOK {
		t.Fatalf("switch to remove status = %d, want 200", remRec.Code)
	}
	assertNoSecretLeak("global switch to remove", remRec.Body.String(), syntheticTaskOld, syntheticGlobalToken)
	storedAfterRemove, err := pg.GetGlobalProxyRewriteRule(created.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule after remove: %v", err)
	}
	if storedAfterRemove.ReplaceValue != "" || storedAfterRemove.MatchPattern != "" || storedAfterRemove.MatchMode != traffic.MatchModeString {
		t.Fatalf("after switching to remove, stale fields persisted: hasReplace=%v hasPattern=%v matchMode=%q",
			storedAfterRemove.ReplaceValue != "", storedAfterRemove.MatchPattern != "", storedAfterRemove.MatchMode)
	}

	// 5. Pre-upgrade legacy remove row with residual secret values in DB must not leak in list/reorder responses.
	var legacyGlobalID int64
	err = pg.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES (NULL, 'legacy-global-remove', 30, true, 'exact_host', 'legacy.example.test', '[]'::jsonb, 'request_header', 'remove', 'Authorization', 'string', $1, $2)
RETURNING id`, syntheticLegacyGlobal, syntheticLegacyGlobal).Scan(&legacyGlobalID)
	if err != nil {
		t.Fatalf("insert legacy global remove row: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(legacyGlobalID)
		_ = m.ReloadProxyRewriteRules()
	})
	legacyGlobalListRec := httptest.NewRecorder()
	srv.trafficListRewriteRules(legacyGlobalListRec, httptest.NewRequest(http.MethodGet, "/api/traffic/rewrite-rules", nil))
	if legacyGlobalListRec.Code != http.StatusOK {
		t.Fatalf("list global rules with legacy remove row status = %d, want 200", legacyGlobalListRec.Code)
	}
	assertNoSecretLeak("global list (legacy remove row)", legacyGlobalListRec.Body.String(), syntheticLegacyGlobal)

	legacyGlobalRevealRec := httptest.NewRecorder()
	legacyGlobalRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/reveal", legacyGlobalID), nil)
	legacyGlobalRevealReq.SetPathValue("id", fmt.Sprintf("%d", legacyGlobalID))
	srv.trafficRevealRewriteRule(legacyGlobalRevealRec, legacyGlobalRevealReq)
	if legacyGlobalRevealRec.Code != http.StatusOK {
		t.Fatalf("global reveal on legacy remove row status = %d, want 200", legacyGlobalRevealRec.Code)
	}
	assertNoSecretLeak("global reveal (legacy remove row)", legacyGlobalRevealRec.Body.String(), syntheticLegacyGlobal)

	// 6. Task scope: create, list, reorder, partial update, sensitive-to-plain rename, reveal, cross-scope 404, legacy remove row.
	task, err := pg.CreateTaskWithOptions("synthetic rewrite task", "verify task rewrite credential protection", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		_ = m.ReloadProxyRewriteRules()
	})
	taskIDStr := fmt.Sprintf("%d", task.ID)

	taskRuleBody, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Task Cookie Replace",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "task.example.test",
		"section":       "request_header",
		"action":        "replace",
		"match_key":     "Cookie",
		"match_mode":    "string",
		"match_pattern": syntheticTaskOld,
		"replace_value": syntheticTaskNew,
	})
	tCreateRec := httptest.NewRecorder()
	tCreateReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), bytes.NewReader(taskRuleBody))
	tCreateReq.SetPathValue("id", taskIDStr)
	srv.taskCreateRewriteRule(tCreateRec, tCreateReq)
	if tCreateRec.Code != http.StatusOK {
		t.Fatalf("taskCreateRewriteRule status = %d, want 200", tCreateRec.Code)
	}
	assertNoSecretLeak("task create", tCreateRec.Body.String(), syntheticTaskOld, syntheticTaskNew)
	var taskRule proxyRewriteRuleResp
	if err := json.Unmarshal(tCreateRec.Body.Bytes(), &taskRule); err != nil {
		t.Fatalf("unmarshal task rule: %v", err)
	}
	if !taskRule.Sensitive || !taskRule.HasMatchPattern || !taskRule.HasReplaceValue || taskRule.MatchPattern != "" || taskRule.ReplaceValue != "" || taskRule.MaskedSummary != "Cookie: •••••••• → ••••••••" {
		t.Fatalf("task create redaction mismatch: id=%d sensitive=%v hasPattern=%v hasReplace=%v patternEmpty=%v replaceEmpty=%v maskedSummary=%q",
			taskRule.ID, taskRule.Sensitive, taskRule.HasMatchPattern, taskRule.HasReplaceValue, taskRule.MatchPattern == "", taskRule.ReplaceValue == "", taskRule.MaskedSummary)
	}

	tListRec := httptest.NewRecorder()
	tListReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), nil)
	tListReq.SetPathValue("id", taskIDStr)
	srv.taskListRewriteRules(tListRec, tListReq)
	if tListRec.Code != http.StatusOK {
		t.Fatalf("taskListRewriteRules status = %d, want 200", tListRec.Code)
	}
	assertNoSecretLeak("task list", tListRec.Body.String(), syntheticTaskOld, syntheticTaskNew)

	tReorderBody, _ := json.Marshal(map[string]any{"ids": []int64{taskRule.ID}})
	tReorderRec := httptest.NewRecorder()
	tReorderReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/reorder", task.ID), bytes.NewReader(tReorderBody))
	tReorderReq.SetPathValue("id", taskIDStr)
	srv.taskReorderRewriteRules(tReorderRec, tReorderReq)
	if tReorderRec.Code != http.StatusOK {
		t.Fatalf("taskReorderRewriteRules status = %d, want 200", tReorderRec.Code)
	}
	assertNoSecretLeak("task reorder", tReorderRec.Body.String(), syntheticTaskOld, syntheticTaskNew)

	// Task reveal returns stored values with Cache-Control: no-store; cross-scope reveal returns 404.
	tRevealRec := httptest.NewRecorder()
	tRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d/reveal", task.ID, taskRule.ID), nil)
	tRevealReq.SetPathValue("id", taskIDStr)
	tRevealReq.SetPathValue("rid", fmt.Sprintf("%d", taskRule.ID))
	srv.taskRevealRewriteRule(tRevealRec, tRevealReq)
	if tRevealRec.Code != http.StatusOK {
		t.Fatalf("taskRevealRewriteRule status = %d, want 200", tRevealRec.Code)
	}
	if cc := tRevealRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("task reveal Cache-Control = %q, want no-store", cc)
	}
	var taskRevealed struct {
		ID           int64  `json:"id"`
		MatchPattern string `json:"match_pattern"`
		ReplaceValue string `json:"replace_value"`
	}
	if err := json.Unmarshal(tRevealRec.Body.Bytes(), &taskRevealed); err != nil {
		t.Fatalf("unmarshal task reveal: %v", err)
	}
	if taskRevealed.ID != taskRule.ID || taskRevealed.MatchPattern != syntheticTaskOld || taskRevealed.ReplaceValue != syntheticTaskNew {
		t.Fatalf("task reveal mismatch: id=%d oldMatched=%v newMatched=%v",
			taskRevealed.ID, taskRevealed.MatchPattern == syntheticTaskOld, taskRevealed.ReplaceValue == syntheticTaskNew)
	}

	crossGlobalRevealRec := httptest.NewRecorder()
	crossGlobalRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/reveal", taskRule.ID), nil)
	crossGlobalRevealReq.SetPathValue("id", fmt.Sprintf("%d", taskRule.ID))
	srv.trafficRevealRewriteRule(crossGlobalRevealRec, crossGlobalRevealReq)
	if crossGlobalRevealRec.Code != http.StatusNotFound {
		t.Fatalf("global reveal on task rule status = %d, want 404", crossGlobalRevealRec.Code)
	}

	crossTaskRevealRec := httptest.NewRecorder()
	crossTaskRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d/reveal", task.ID, created.ID), nil)
	crossTaskRevealReq.SetPathValue("id", taskIDStr)
	crossTaskRevealReq.SetPathValue("rid", fmt.Sprintf("%d", created.ID))
	srv.taskRevealRewriteRule(crossTaskRevealRec, crossTaskRevealReq)
	if crossTaskRevealRec.Code != http.StatusNotFound {
		t.Fatalf("task reveal on global rule status = %d, want 404", crossTaskRevealRec.Code)
	}

	// Edit task rule name only (omitting match_pattern & replace_value) -> both preserved and response redacted.
	tUpdBody, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Task Cookie Renamed",
		"priority":      15,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "task.example.test",
		"section":       "request_header",
		"action":        "replace",
		"match_key":     "Cookie",
		"match_mode":    "string",
	})
	tUpdRec := httptest.NewRecorder()
	tUpdReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, taskRule.ID), bytes.NewReader(tUpdBody))
	tUpdReq.SetPathValue("id", taskIDStr)
	tUpdReq.SetPathValue("rid", fmt.Sprintf("%d", taskRule.ID))
	srv.taskUpdateRewriteRule(tUpdRec, tUpdReq)
	if tUpdRec.Code != http.StatusOK {
		t.Fatalf("taskUpdateRewriteRule status = %d, want 200", tUpdRec.Code)
	}
	assertNoSecretLeak("task partial update", tUpdRec.Body.String(), syntheticTaskOld, syntheticTaskNew)
	storedTaskRule, err := pg.GetTaskProxyRewriteRule(task.ID, taskRule.ID)
	if err != nil {
		t.Fatalf("GetTaskProxyRewriteRule: %v", err)
	}
	if storedTaskRule.MatchPattern != syntheticTaskOld || storedTaskRule.ReplaceValue != syntheticTaskNew {
		t.Fatalf("task rule secrets not preserved: oldPreserved=%v newPreserved=%v",
			storedTaskRule.MatchPattern == syntheticTaskOld, storedTaskRule.ReplaceValue == syntheticTaskNew)
	}

	// Task sensitive-to-plain key rename while omitting secret fields must not carry over old secrets.
	tDowngradeBody, _ := json.Marshal(map[string]any{
		"name":          "Synthetic Task Downgrade Check",
		"priority":      15,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "task.example.test",
		"section":       "request_header",
		"action":        "replace",
		"match_key":     "X-Plain-Header",
		"match_mode":    "string",
	})
	tDowngradeRec := httptest.NewRecorder()
	tDowngradeReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d", task.ID, taskRule.ID), bytes.NewReader(tDowngradeBody))
	tDowngradeReq.SetPathValue("id", taskIDStr)
	tDowngradeReq.SetPathValue("rid", fmt.Sprintf("%d", taskRule.ID))
	srv.taskUpdateRewriteRule(tDowngradeRec, tDowngradeReq)
	if tDowngradeRec.Code != http.StatusOK {
		t.Fatalf("task sensitive-to-plain rename status = %d, want 200", tDowngradeRec.Code)
	}
	assertNoSecretLeak("task sensitive-to-plain rename", tDowngradeRec.Body.String(), syntheticTaskOld, syntheticTaskNew)
	storedTaskAfterRename, err := pg.GetTaskProxyRewriteRule(task.ID, taskRule.ID)
	if err != nil {
		t.Fatalf("GetTaskProxyRewriteRule after rename: %v", err)
	}
	if storedTaskAfterRename.MatchPattern != "" || storedTaskAfterRename.ReplaceValue != "" {
		t.Fatalf("task sensitive-to-plain rename unexpectedly retained secrets: hasPattern=%v hasReplace=%v",
			storedTaskAfterRename.MatchPattern != "", storedTaskAfterRename.ReplaceValue != "")
	}

	// Pre-upgrade legacy task remove row with residual secret values must not leak in task list/reorder responses.
	var legacyTaskRuleID int64
	err = pg.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES ($1, 'legacy-task-remove', 30, true, 'exact_host', 'legacy-task.example.test', '[]'::jsonb, 'request_header', 'remove', 'Cookie', 'string', $2, $3)
RETURNING id`, task.ID, syntheticLegacyTaskOld, syntheticLegacyTaskNew).Scan(&legacyTaskRuleID)
	if err != nil {
		t.Fatalf("insert legacy task remove row: %v", err)
	}
	tLegacyListRec := httptest.NewRecorder()
	tLegacyListReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), nil)
	tLegacyListReq.SetPathValue("id", taskIDStr)
	srv.taskListRewriteRules(tLegacyListRec, tLegacyListReq)
	if tLegacyListRec.Code != http.StatusOK {
		t.Fatalf("taskListRewriteRules with legacy remove row status = %d, want 200", tLegacyListRec.Code)
	}
	assertNoSecretLeak("task list (legacy remove row)", tLegacyListRec.Body.String(), syntheticLegacyTaskOld, syntheticLegacyTaskNew)

	tLegacyRevealRec := httptest.NewRecorder()
	tLegacyRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules/%d/reveal", task.ID, legacyTaskRuleID), nil)
	tLegacyRevealReq.SetPathValue("id", taskIDStr)
	tLegacyRevealReq.SetPathValue("rid", fmt.Sprintf("%d", legacyTaskRuleID))
	srv.taskRevealRewriteRule(tLegacyRevealRec, tLegacyRevealReq)
	if tLegacyRevealRec.Code != http.StatusOK {
		t.Fatalf("task reveal on legacy remove row status = %d, want 200", tLegacyRevealRec.Code)
	}
	assertNoSecretLeak("task reveal (legacy remove row)", tLegacyRevealRec.Body.String(), syntheticLegacyTaskOld, syntheticLegacyTaskNew)

	// 7. Delete succeeds in DB even when subsequent proxy reload fails -> 200 with deleted:true + reload_error.
	var brokenID int64
	err = pg.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES (NULL, 'broken-reload-trigger', 999, true, 'url_regex', '[invalid(', '[]'::jsonb, 'request_header', 'set', 'X-Test', 'string', '', '1')
RETURNING id`).Scan(&brokenID)
	if err != nil {
		t.Fatalf("insert broken rule: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(brokenID)
		_ = m.ReloadProxyRewriteRules()
	})

	delRec := httptest.NewRecorder()
	delReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/traffic/rewrite-rules/%d", created.ID), nil)
	delReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficDeleteRewriteRule(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete with reload failure status = %d, want 200", delRec.Code)
	}
	var delResp struct {
		Deleted     bool   `json:"deleted"`
		ReloadError string `json:"reload_error"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("unmarshal delete resp: %v", err)
	}
	if !delResp.Deleted || delResp.ReloadError == "" {
		t.Fatalf("delete resp mismatch: deleted=%v hasReloadError=%v", delResp.Deleted, delResp.ReloadError != "")
	}
	if _, err := pg.GetGlobalProxyRewriteRule(created.ID); err == nil {
		t.Fatalf("expected deleted rule id=%d to be absent from DB", created.ID)
	}
}

func TestProxyRewriteCredentialRegressionUnit(t *testing.T) {
	const (
		placeholderSecret = "Bearer dummy-unit-secret-001"
		placeholderOld    = "old-dummy-unit-sid="
		placeholderNew    = "new-dummy-unit-sid="
	)

	// 1. Renaming match_key from sensitive -> non-sensitive must NOT carry over omitted secret fields.
	existingAuthSet := db.ProxyRewriteRule{
		ID:           1,
		Name:         "Dummy Auth",
		Priority:     10,
		Enabled:      true,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionSet,
		MatchKey:     "Authorization",
		MatchMode:    traffic.MatchModeString,
		ReplaceValue: placeholderSecret,
	}
	inSameKey, err := validateProxyRewriteRuleReq(&proxyRewriteRuleReq{
		Name:         "Dummy Auth Renamed",
		Priority:     15,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionSet,
		MatchKey:     "Authorization",
		MatchMode:    traffic.MatchModeString,
	}, &existingAuthSet)
	if err != nil {
		t.Fatalf("validateProxyRewriteRuleReq same sensitive key: %v", err)
	}
	if inSameKey.ReplaceValue != placeholderSecret {
		t.Fatalf("same sensitive key replace_value = %q, want %q", inSameKey.ReplaceValue, placeholderSecret)
	}

	inPlainKey, err := validateProxyRewriteRuleReq(&proxyRewriteRuleReq{
		Name:         "Downgraded Header",
		Priority:     15,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionSet,
		MatchKey:     "X-Debug-Header",
		MatchMode:    traffic.MatchModeString,
	}, &existingAuthSet)
	if err != nil {
		t.Fatalf("validateProxyRewriteRuleReq downgraded key: %v", err)
	}
	if inPlainKey.ReplaceValue != "" {
		t.Fatalf("downgraded sensitive->plain key carried over secret: %q", inPlainKey.ReplaceValue)
	}

	existingCookieReplace := db.ProxyRewriteRule{
		ID:           2,
		Name:         "Dummy Cookie Replace",
		Priority:     10,
		Enabled:      true,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionReplace,
		MatchKey:     "Cookie",
		MatchMode:    traffic.MatchModeString,
		MatchPattern: placeholderOld,
		ReplaceValue: placeholderNew,
	}
	inPlainReplace, err := validateProxyRewriteRuleReq(&proxyRewriteRuleReq{
		Name:         "Downgraded Replace",
		Priority:     10,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionReplace,
		MatchKey:     "X-Trace-Header",
		MatchMode:    traffic.MatchModeString,
	}, &existingCookieReplace)
	if err != nil {
		t.Fatalf("validateProxyRewriteRuleReq downgraded replace: %v", err)
	}
	if inPlainReplace.MatchPattern != "" || inPlainReplace.ReplaceValue != "" {
		t.Fatalf("downgraded replace carried over secrets: match_pattern=%q replace_value=%q", inPlainReplace.MatchPattern, inPlainReplace.ReplaceValue)
	}

	// 2. Legacy pre-upgrade remove rules with residual values must be stripped on read/redact
	// and must not resurrect residual values if switched back to set.
	legacyRemove := db.ProxyRewriteRule{
		ID:           3,
		Name:         "Legacy Remove",
		Priority:     10,
		Enabled:      true,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "legacy.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionRemove,
		MatchKey:     "Authorization",
		MatchMode:    traffic.MatchModeRegex,
		MatchPattern: placeholderOld,
		ReplaceValue: placeholderSecret,
	}
	redactedLegacy := redactProxyRewriteRule(legacyRemove)
	if redactedLegacy.MatchPattern != "" || redactedLegacy.ReplaceValue != "" || redactedLegacy.HasMatchPattern || redactedLegacy.HasReplaceValue {
		t.Fatalf("redactProxyRewriteRule leaked legacy remove fields: %+v", redactedLegacy)
	}

	resurrected, err := validateProxyRewriteRuleReq(&proxyRewriteRuleReq{
		Name:         "Switch Legacy Remove To Set",
		Priority:     10,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "legacy.example.test",
		Section:      traffic.SectionRequestHeader,
		Action:       traffic.ActionSet,
		MatchKey:     "Authorization",
		MatchMode:    traffic.MatchModeString,
	}, &legacyRemove)
	if err != nil {
		t.Fatalf("validateProxyRewriteRuleReq switch legacy remove to set: %v", err)
	}
	if resurrected.ReplaceValue != "" || resurrected.MatchPattern != "" {
		t.Fatalf("switching legacy remove to set resurrected residual secret: %+v", resurrected)
	}

	// Legacy body remove rule with residual replace_value and match_key.
	legacyBodyRemove := db.ProxyRewriteRule{
		ID:           4,
		Name:         "Legacy Body Remove",
		Priority:     10,
		Enabled:      true,
		ScopeType:    traffic.ScopeExactHost,
		ScopePattern: "legacy.example.test",
		Section:      traffic.SectionRequestBody,
		Action:       traffic.ActionRemove,
		MatchKey:     "Authorization",
		MatchMode:    traffic.MatchModeString,
		MatchPattern: "dummy-body-snippet",
		ReplaceValue: placeholderSecret,
	}
	redactedBodyRemove := redactProxyRewriteRule(legacyBodyRemove)
	if redactedBodyRemove.MatchKey != "" || redactedBodyRemove.ReplaceValue != "" || redactedBodyRemove.HasReplaceValue {
		t.Fatalf("redactProxyRewriteRule leaked legacy body remove fields: %+v", redactedBodyRemove)
	}
	if redactedBodyRemove.MatchPattern != "dummy-body-snippet" {
		t.Fatalf("redactProxyRewriteRule dropped active body remove match_pattern: %+v", redactedBodyRemove)
	}
}
