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
		`{"name":"no scope","scope_type":"exact_host","scope_pattern":"","section":"request_header","action":"set","match_key":"Authorization","replace_value":"Bearer x"}`,
		`{"name":"bad regex","scope_type":"url_regex","scope_pattern":"[invalid(","section":"request_header","action":"set","match_key":"Authorization","replace_value":"Bearer x"}`,
	}
	for _, body := range badBodies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", strings.NewReader(body))
		srv.trafficCreateRewriteRule(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// 2. Create valid global rule via API -> automatically reloads running proxy.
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
		"replace_value": "Bearer live-v1",
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(createPayload))
	srv.trafficCreateRewriteRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create rule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created db.ProxyRewriteRule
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
	if string(gotBody) != "auth=Bearer live-v1" {
		t.Fatalf("proxied response = %q, want %q", string(gotBody), "auth=Bearer live-v1")
	}

	// 3. Toggle rule off via API -> stops rewriting immediately without restart.
	toggleRec := httptest.NewRecorder()
	toggleReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/toggle", created.ID), strings.NewReader(`{"enabled":false}`))
	toggleReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficToggleRewriteRule(toggleRec, toggleReq)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle status = %d, body = %s", toggleRec.Code, toggleRec.Body.String())
	}

	resp2, err := client.Get(upstream.URL + "/check")
	if err != nil {
		t.Fatalf("client.Get after toggle: %v", err)
	}
	gotBody2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(gotBody2) != "auth=" {
		t.Fatalf("after toggle off, proxied response = %q, want %q", string(gotBody2), "auth=")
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
	createRule := func(name string, prio int, val string) db.ProxyRewriteRule {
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
			t.Fatalf("taskCreateRewriteRule(%s) status = %d, body = %s", name, rRec.Code, rRec.Body.String())
		}
		var out db.ProxyRewriteRule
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
		OK    bool                  `json:"ok"`
		Rules []db.ProxyRewriteRule `json:"rules"`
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
