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
		dummyToken = "Bearer dummy-token-alpha-001"
		dummyOld   = "old-dummy-sid="
		dummyNew   = "new-dummy-sid="
	)

	// 1. Create a global sensitive rule and verify create + list responses redact plaintext.
	createBody, _ := json.Marshal(map[string]any{
		"name":          "Dummy Global Auth",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
		"replace_value": dummyToken,
	})
	rec := httptest.NewRecorder()
	srv.trafficCreateRewriteRule(rec, httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(createBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("create global rule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), dummyToken) {
		t.Fatalf("create response leaked plaintext secret: %s", rec.Body.String())
	}
	var created proxyRewriteRuleResp
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(created.ID)
		_ = m.ReloadProxyRewriteRules()
	})
	if !created.Sensitive || !created.HasReplaceValue || created.ReplaceValue != "" {
		t.Fatalf("created response = %+v, want sensitive=true has_replace_value=true replace_value=\"\"", created)
	}

	// List global rules must omit plaintext secret and return masked summary without prefixes.
	listRec := httptest.NewRecorder()
	srv.trafficListRewriteRules(listRec, httptest.NewRequest(http.MethodGet, "/api/traffic/rewrite-rules", nil))
	if listRec.Code != http.StatusOK {
		t.Fatalf("list global rules status = %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), dummyToken) {
		t.Fatalf("global list response leaked plaintext secret: %s", listRec.Body.String())
	}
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
		t.Fatalf("created rule id=%d missing from global list", created.ID)
	}
	if found.ReplaceValue != "" || found.MaskedSummary != "Authorization: ••••••••" {
		t.Fatalf("global list rule = %+v, want redacted replace_value and pure masked summary", *found)
	}

	// Explicit reveal endpoint returns stored plaintext with Cache-Control: no-store.
	revealRec := httptest.NewRecorder()
	revealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/reveal", created.ID), nil)
	revealReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficRevealRewriteRule(revealRec, revealReq)
	if revealRec.Code != http.StatusOK {
		t.Fatalf("reveal status = %d, body = %s", revealRec.Code, revealRec.Body.String())
	}
	if cc := revealRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reveal Cache-Control = %q, want no-store", cc)
	}
	var revealed struct {
		ReplaceValue string `json:"replace_value"`
	}
	if err := json.Unmarshal(revealRec.Body.Bytes(), &revealed); err != nil {
		t.Fatalf("unmarshal reveal: %v", err)
	}
	if revealed.ReplaceValue != dummyToken {
		t.Fatalf("reveal replace_value = %q, want %q", revealed.ReplaceValue, dummyToken)
	}

	// 2. Editing non-secret fields (omitting replace_value) must preserve the stored credential.
	updateOtherFields, _ := json.Marshal(map[string]any{
		"name":          "Dummy Global Auth Renamed",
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
		t.Fatalf("update non-secret fields status = %d, body = %s", updRec.Code, updRec.Body.String())
	}
	if strings.Contains(updRec.Body.String(), dummyToken) {
		t.Fatalf("update response leaked plaintext secret: %s", updRec.Body.String())
	}
	stored, err := pg.GetGlobalProxyRewriteRule(created.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule: %v", err)
	}
	if stored.Name != "Dummy Global Auth Renamed" || stored.ReplaceValue != dummyToken {
		t.Fatalf("after non-secret edit, stored = %+v, want preserved replace_value %q", stored, dummyToken)
	}

	// 3. Switching action to remove must clear unused sensitive fields even if stale values are sent.
	switchToRemove, _ := json.Marshal(map[string]any{
		"name":          "Dummy Global Auth Remove",
		"priority":      20,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "auth2.example.test",
		"section":       "request_header",
		"action":        "remove",
		"match_key":     "Authorization",
		"match_mode":    "regex",
		"match_pattern": dummyOld,
		"replace_value": dummyToken,
	})
	remRec := httptest.NewRecorder()
	remReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/traffic/rewrite-rules/%d", created.ID), bytes.NewReader(switchToRemove))
	remReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficUpdateRewriteRule(remRec, remReq)
	if remRec.Code != http.StatusOK {
		t.Fatalf("switch to remove status = %d, body = %s", remRec.Code, remRec.Body.String())
	}
	storedAfterRemove, err := pg.GetGlobalProxyRewriteRule(created.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule after remove: %v", err)
	}
	if storedAfterRemove.ReplaceValue != "" || storedAfterRemove.MatchPattern != "" || storedAfterRemove.MatchMode != traffic.MatchModeString {
		t.Fatalf("after switching to remove, stale fields persisted: %+v", storedAfterRemove)
	}

	// 4. Task-scoped list redaction, reveal, and partial-edit preservation.
	task, err := pg.CreateTask("dummy-rewrite-task desc", "dummy-rewrite-task goal", nil, 0, 600)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_ = m.ReloadProxyRewriteRules()
	})

	taskRuleBody, _ := json.Marshal(map[string]any{
		"name":          "Dummy Task Cookie Replace",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "task.example.test",
		"section":       "request_header",
		"action":        "replace",
		"match_key":     "Cookie",
		"match_mode":    "string",
		"match_pattern": dummyOld,
		"replace_value": dummyNew,
	})
	tCreateRec := httptest.NewRecorder()
	tCreateReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), bytes.NewReader(taskRuleBody))
	tCreateReq.SetPathValue("id", fmt.Sprintf("%d", task.ID))
	srv.taskCreateRewriteRule(tCreateRec, tCreateReq)
	if tCreateRec.Code != http.StatusOK {
		t.Fatalf("taskCreateRewriteRule status = %d, body = %s", tCreateRec.Code, tCreateRec.Body.String())
	}
	var taskRule proxyRewriteRuleResp
	if err := json.Unmarshal(tCreateRec.Body.Bytes(), &taskRule); err != nil {
		t.Fatalf("unmarshal task rule: %v", err)
	}

	tListRec := httptest.NewRecorder()
	tListReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), nil)
	tListReq.SetPathValue("id", fmt.Sprintf("%d", task.ID))
	srv.taskListRewriteRules(tListRec, tListReq)
	if tListRec.Code != http.StatusOK {
		t.Fatalf("taskListRewriteRules status = %d", tListRec.Code)
	}
	if strings.Contains(tListRec.Body.String(), dummyOld) || strings.Contains(tListRec.Body.String(), dummyNew) {
		t.Fatalf("task list response leaked plaintext old/new secret: %s", tListRec.Body.String())
	}

	// Edit task rule name only (omitting match_pattern & replace_value) -> both preserved.
	tUpdBody, _ := json.Marshal(map[string]any{
		"name":          "Dummy Task Cookie Renamed",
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
	tUpdReq.SetPathValue("id", fmt.Sprintf("%d", task.ID))
	tUpdReq.SetPathValue("rid", fmt.Sprintf("%d", taskRule.ID))
	srv.taskUpdateRewriteRule(tUpdRec, tUpdReq)
	if tUpdRec.Code != http.StatusOK {
		t.Fatalf("taskUpdateRewriteRule status = %d, body = %s", tUpdRec.Code, tUpdRec.Body.String())
	}
	storedTaskRule, err := pg.GetTaskProxyRewriteRule(task.ID, taskRule.ID)
	if err != nil {
		t.Fatalf("GetTaskProxyRewriteRule: %v", err)
	}
	if storedTaskRule.MatchPattern != dummyOld || storedTaskRule.ReplaceValue != dummyNew {
		t.Fatalf("task rule secrets not preserved: %+v", storedTaskRule)
	}

	// 5. Delete succeeds in DB even when subsequent proxy reload fails -> 200 with deleted:true + reload_error.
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
		t.Fatalf("delete with reload failure status = %d, want 200; body = %s", delRec.Code, delRec.Body.String())
	}
	var delResp struct {
		Deleted     bool   `json:"deleted"`
		ReloadError string `json:"reload_error"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("unmarshal delete resp: %v", err)
	}
	if !delResp.Deleted || delResp.ReloadError == "" {
		t.Fatalf("delete resp = %+v, want deleted=true and non-empty reload_error", delResp)
	}
	if _, err := pg.GetGlobalProxyRewriteRule(created.ID); err == nil {
		t.Fatalf("expected deleted rule id=%d to be absent from DB", created.ID)
	}
	_, _ = pg.DeleteGlobalProxyRewriteRule(brokenID)
	_ = m.ReloadProxyRewriteRules()

	// 6. Renaming a sensitive key to a non-sensitive key while omitting secret fields
	// must NOT carry over the old credential into a visible non-sensitive response.
	const renameSecret = "Bearer dummy-rename-secret-001"
	renameCreateBody, _ := json.Marshal(map[string]any{
		"name":          "Dummy Sensitive Before Rename",
		"priority":      30,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "rename.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
		"replace_value": renameSecret,
	})
	renameCreateRec := httptest.NewRecorder()
	srv.trafficCreateRewriteRule(renameCreateRec, httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(renameCreateBody)))
	if renameCreateRec.Code != http.StatusOK {
		t.Fatalf("create rename test rule status = %d, body = %s", renameCreateRec.Code, renameCreateRec.Body.String())
	}
	var renameRule proxyRewriteRuleResp
	if err := json.Unmarshal(renameCreateRec.Body.Bytes(), &renameRule); err != nil {
		t.Fatalf("unmarshal rename rule: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(renameRule.ID)
		_ = m.ReloadProxyRewriteRules()
	})

	renamePutBody, _ := json.Marshal(map[string]any{
		"name":          "Dummy Renamed To Plain Header",
		"priority":      30,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": "rename.example.test",
		"section":       "request_header",
		"action":        "set",
		"match_key":     "X-Plain-Trace",
		"match_mode":    "string",
	})
	renamePutRec := httptest.NewRecorder()
	renamePutReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/traffic/rewrite-rules/%d", renameRule.ID), bytes.NewReader(renamePutBody))
	renamePutReq.SetPathValue("id", fmt.Sprintf("%d", renameRule.ID))
	srv.trafficUpdateRewriteRule(renamePutRec, renamePutReq)
	if renamePutRec.Code != http.StatusOK {
		t.Fatalf("rename to non-sensitive header status = %d, body = %s", renamePutRec.Code, renamePutRec.Body.String())
	}
	if strings.Contains(renamePutRec.Body.String(), renameSecret) {
		t.Fatalf("rename PUT response leaked old sensitive value as plaintext: %s", renamePutRec.Body.String())
	}
	storedRenamed, err := pg.GetGlobalProxyRewriteRule(renameRule.ID)
	if err != nil {
		t.Fatalf("GetGlobalProxyRewriteRule after rename: %v", err)
	}
	if storedRenamed.ReplaceValue != "" {
		t.Fatalf("stored replace_value after sensitive->plain key rename = %q, want empty", storedRenamed.ReplaceValue)
	}

	// 7. Pre-upgrade legacy remove rules with residual values in DB must never leak
	// those residual values in global/task list, reorder, reveal, or save responses.
	const (
		legacyGlobalMatch = "legacy-dummy-old-match"
		legacyGlobalVal   = "Bearer legacy-dummy-global-001"
		legacyTaskMatch   = "legacy-dummy-task-match"
		legacyTaskVal     = "sid=legacy-dummy-task-002"
	)
	var legacyGlobalID int64
	err = pg.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES (NULL, 'legacy-global-remove', 40, false, 'exact_host', 'legacy.example.test', '[]'::jsonb, 'request_header', 'remove', 'Authorization', 'regex', $1, $2)
RETURNING id`, legacyGlobalMatch, legacyGlobalVal).Scan(&legacyGlobalID)
	if err != nil {
		t.Fatalf("insert legacy global remove rule: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(legacyGlobalID)
		_ = m.ReloadProxyRewriteRules()
	})

	var legacyTaskRuleID int64
	err = pg.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES ($1, 'legacy-task-remove', 40, false, 'exact_host', 'legacy.example.test', '[]'::jsonb, 'request_header', 'remove', 'Cookie', 'string', $2, $3)
RETURNING id`, task.ID, legacyTaskMatch, legacyTaskVal).Scan(&legacyTaskRuleID)
	if err != nil {
		t.Fatalf("insert legacy task remove rule: %v", err)
	}

	// Global list must strip legacy residual values.
	legacyListRec := httptest.NewRecorder()
	srv.trafficListRewriteRules(legacyListRec, httptest.NewRequest(http.MethodGet, "/api/traffic/rewrite-rules", nil))
	if legacyListRec.Code != http.StatusOK {
		t.Fatalf("legacy global list status = %d", legacyListRec.Code)
	}
	if strings.Contains(legacyListRec.Body.String(), legacyGlobalMatch) || strings.Contains(legacyListRec.Body.String(), legacyGlobalVal) {
		t.Fatalf("global list leaked legacy remove residual values: %s", legacyListRec.Body.String())
	}

	// Task list must strip legacy residual values.
	legacyTaskListRec := httptest.NewRecorder()
	legacyTaskListReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%d/rewrite-rules", task.ID), nil)
	legacyTaskListReq.SetPathValue("id", fmt.Sprintf("%d", task.ID))
	srv.taskListRewriteRules(legacyTaskListRec, legacyTaskListReq)
	if legacyTaskListRec.Code != http.StatusOK {
		t.Fatalf("legacy task list status = %d", legacyTaskListRec.Code)
	}
	if strings.Contains(legacyTaskListRec.Body.String(), legacyTaskMatch) || strings.Contains(legacyTaskListRec.Body.String(), legacyTaskVal) {
		t.Fatalf("task list leaked legacy remove residual values: %s", legacyTaskListRec.Body.String())
	}

	// Reveal endpoint on legacy remove rule must not return dead residual values.
	legacyRevealRec := httptest.NewRecorder()
	legacyRevealReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/reveal", legacyGlobalID), nil)
	legacyRevealReq.SetPathValue("id", fmt.Sprintf("%d", legacyGlobalID))
	srv.trafficRevealRewriteRule(legacyRevealRec, legacyRevealReq)
	if legacyRevealRec.Code != http.StatusOK {
		t.Fatalf("legacy reveal status = %d", legacyRevealRec.Code)
	}
	if strings.Contains(legacyRevealRec.Body.String(), legacyGlobalMatch) || strings.Contains(legacyRevealRec.Body.String(), legacyGlobalVal) {
		t.Fatalf("reveal endpoint leaked legacy remove residual values: %s", legacyRevealRec.Body.String())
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
