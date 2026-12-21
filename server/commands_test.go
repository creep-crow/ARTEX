package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

func TestLLMRecordsUnassignedFilterAndDelete(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		return rec
	}

	tag := "unassigned-http-" + uuid.NewString()
	taskID := "task-" + tag
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_records WHERE session_id LIKE $1`, tag+"%")
	}()

	// Seed 2 unassigned (task_id IS NULL) rows and 1 task-assigned row.
	for _, r := range []*pgdb.LLMRecord{
		{Model: "m-test", SessionID: tag + "-null-1", TaskID: "", Status: "ok"},
		{Model: "m-test", SessionID: tag + "-null-2", TaskID: "", Status: "ok"},
		{Model: "m-test", SessionID: tag + "-assigned", TaskID: taskID, Status: "ok"},
	} {
		if err := m.pg.InsertLLMRecord(r); err != nil {
			t.Fatal(err)
		}
	}

	// GET /api/llm/records/tasks includes "unassigned".
	res := req(http.MethodGet, "/api/llm/records/tasks", "")
	if res.Code != http.StatusOK {
		t.Fatalf("GET /api/llm/records/tasks status=%d body=%s", res.Code, res.Body.String())
	}
	var tasksResp struct {
		Tasks []pgdb.LLMTask `json:"tasks"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &tasksResp); err != nil {
		t.Fatal(err)
	}
	foundUnassigned := false
	for _, item := range tasksResp.Tasks {
		if item.TaskID == pgdb.UnassignedLLMTaskID && item.Count >= 2 {
			foundUnassigned = true
		}
	}
	if !foundUnassigned {
		t.Fatalf("expected unassigned entry in tasks=%+v", tasksResp.Tasks)
	}

	// GET /api/llm/records?task=unassigned and ?unassigned=true both list only NULL rows.
	for _, path := range []string{
		"/api/llm/records?task=unassigned&session=" + tag,
		"/api/llm/records?unassigned=true&session=" + tag,
	} {
		res = req(http.MethodGet, path, "")
		if res.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, res.Code, res.Body.String())
		}
		var listResp struct {
			Records []pgdb.LLMRecord `json:"records"`
			Total   int              `json:"total"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &listResp); err != nil {
			t.Fatal(err)
		}
		if listResp.Total != 2 || len(listResp.Records) != 2 {
			t.Fatalf("GET %s total=%d len=%d, want 2", path, listResp.Total, len(listResp.Records))
		}
	}

	// DELETE /api/llm/records with no filter still rejects with 400.
	res = req(http.MethodDelete, "/api/llm/records", "")
	if res.Code != http.StatusBadRequest {
		t.Fatalf("DELETE without task status=%d, want 400", res.Code)
	}

	// DELETE /api/llm/records?task=unassigned succeeds with HTTP 200 and leaves taskID intact.
	res = req(http.MethodDelete, "/api/llm/records?task=unassigned", "")
	if res.Code != http.StatusOK {
		t.Fatalf("DELETE ?task=unassigned status=%d body=%s", res.Code, res.Body.String())
	}
	var delResp struct {
		Deleted int64 `json:"deleted"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &delResp); err != nil {
		t.Fatal(err)
	}
	if delResp.Deleted < 2 {
		t.Fatalf("DELETE ?task=unassigned deleted=%d, want >=2", delResp.Deleted)
	}

	// Seed one more unassigned row and verify DELETE ?unassigned=true also returns 200.
	if err := m.pg.InsertLLMRecord(&pgdb.LLMRecord{Model: "m-test", SessionID: tag + "-null-3", TaskID: "", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	res = req(http.MethodDelete, "/api/llm/records?unassigned=true", "")
	if res.Code != http.StatusOK {
		t.Fatalf("DELETE ?unassigned=true status=%d body=%s", res.Code, res.Body.String())
	}

	// Task-assigned row must still exist.
	res = req(http.MethodGet, "/api/llm/records?task="+taskID, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), tag+"-assigned") {
		t.Fatalf("assigned record missing after unassigned delete: status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestRetentionSettingsValidationAndScheduledPrune(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	// Restore settings touched by this test.
	prevPatterns := m.LLMRecordRedactPatterns()
	prevCap := m.LLMRecordMaxCaptureBytes()
	prevInclude := m.ArchiveIncludeLLMRecords()
	prevPolicy := m.RetentionPolicy()
	prevInterval := m.RetentionPruneIntervalMinutes()
	defer func() {
		_ = m.SetLLMRecordRedactPatterns(prevPatterns)
		_ = m.SetLLMRecordMaxCaptureBytes(prevCap)
		_ = m.SetArchiveIncludeLLMRecords(prevInclude)
		_ = m.SetRetentionDays(settingLLMRecordsRetentionDays, prevPolicy.LLMRecordsTTLDays)
		_ = m.SetRetentionDays(settingLLMUsageRetentionDays, prevPolicy.LLMUsageTTLDays)
		_ = m.SetRetentionDays(settingServerLogsRetentionDays, prevPolicy.ServerLogsTTLDays)
		_ = m.SetRetentionPruneIntervalMinutes(prevInterval)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		return rec
	}

	// Invalid regex rejected with 400.
	if res := req(http.MethodPut, "/api/settings", `{"llm_record_redact_patterns":"[bad"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("invalid regex status=%d, want 400", res.Code)
	}
	// Negative retention rejected with 400.
	if res := req(http.MethodPut, "/api/settings", `{"llm_records_retention_days":-1}`); res.Code != http.StatusBadRequest {
		t.Fatalf("negative ttl status=%d, want 400", res.Code)
	}
	// Overflowing / above-upper-bound retention days (e.g. 106752, MaxRetentionDays+1) rejected with 400.
	for _, body := range []string{
		`{"llm_records_retention_days":106752}`,
		`{"llm_usage_retention_days":106752}`,
		`{"server_logs_retention_days":106752}`,
		`{"llm_records_retention_days":36501}`,
	} {
		if res := req(http.MethodPut, "/api/settings", body); res.Code != http.StatusBadRequest {
			t.Fatalf("oversized ttl %s status=%d, want 400", body, res.Code)
		}
	}
	// Upper bound MaxRetentionDays is accepted.
	if res := req(http.MethodPut, "/api/settings", `{"llm_records_retention_days":36500}`); res.Code != http.StatusOK {
		t.Fatalf("max retention days status=%d body=%s, want 200", res.Code, res.Body.String())
	}

	// If an invalid/overflowing value is written directly to settings in DB,
	// pruneExpiredAuditRows must halt and NOT delete current rows.
	guardTag := "ret-guard-" + uuid.NewString()
	nowTS := time.Now().UTC()
	if _, err := m.pg.Exec(`INSERT INTO llm_records(ts, model, session_id, status) VALUES ($1, 'm', $2, 'ok')`, nowTS, guardTag); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_records WHERE session_id=$1`, guardTag)
	}()
	if err := m.pg.SetSetting(settingLLMRecordsRetentionDays, "106752"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RetentionPolicyValidated(); err == nil {
		t.Fatal("RetentionPolicyValidated should reject 106752 days from DB")
	}
	s.pruneExpiredAuditRows(context.Background())
	var kept int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE session_id=$1`, guardTag).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatalf("corrupted overflowing retention setting deleted current row: kept=%d, want 1", kept)
	}
	if err := m.SetRetentionDays(settingLLMRecordsRetentionDays, 0); err != nil {
		t.Fatal(err)
	}

	// Seed an expired row in each table, enable retention via PUT /api/settings, and verify pruner deletes them.
	tag := "ret-sched-" + uuid.NewString()
	oldTS := time.Now().UTC().Add(-15 * 24 * time.Hour)
	if _, err := m.pg.Exec(`INSERT INTO llm_records(ts, model, session_id, status) VALUES ($1, 'm', $2, 'ok')`, oldTS, tag); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO llm_usage(ts, model, profile_name, input_tokens, output_tokens, status) VALUES ($1, 'm', $2, 1, 1, 'ok')`, oldTS, tag); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO server_logs(created_at, level, tag, text) VALUES ($1, 'info', $2, 'expired')`, oldTS, tag); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_records WHERE session_id=$1`, tag)
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, tag)
		_, _ = m.pg.Exec(`DELETE FROM server_logs WHERE tag=$1`, tag)
	}()

	res := req(http.MethodPut, "/api/settings", `{
		"llm_records_retention_days": 7,
		"llm_usage_retention_days": 7,
		"server_logs_retention_days": 7,
		"retention_prune_interval_minutes": 45,
		"llm_record_max_capture_bytes": 65536,
		"archive_include_llm_records": false
	}`)
	if res.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings status=%d body=%s", res.Code, res.Body.String())
	}

	// Verify GET /api/settings returns both retention/archive fields and masked proxy credentials.
	origGlobalProxy := m.GlobalProxy()
	origWSOn, origWSBackend, origWSBrave, origWSTavily, origWSProxy := m.WebSearch()
	defer func() {
		_ = m.SetGlobalProxy(origGlobalProxy)
		_ = m.SetWebSearch(origWSOn, origWSBackend, &origWSBrave, &origWSTavily, &origWSProxy)
	}()
	credGlobal := "http://ret-user:ret-secret@proxy.example.invalid:8080"
	credWS := "http://ws-user:ws-secret@ws-proxy.example.invalid:8081"
	if err := m.SetGlobalProxy(credGlobal); err != nil {
		t.Fatal(err)
	}
	if err := m.SetWebSearch(origWSOn, origWSBackend, nil, nil, &credWS); err != nil {
		t.Fatal(err)
	}
	getRes := req(http.MethodGet, "/api/settings", "")
	if getRes.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status=%d body=%s", getRes.Code, getRes.Body.String())
	}
	rawSettings := getRes.Body.String()
	if strings.Contains(rawSettings, "ret-secret") || strings.Contains(rawSettings, "ws-secret") {
		t.Fatalf("GET /api/settings leaked proxy credentials: %s", rawSettings)
	}
	var gotSettings map[string]any
	if err := json.Unmarshal(getRes.Body.Bytes(), &gotSettings); err != nil {
		t.Fatal(err)
	}
	if gotSettings["global_proxy"] != "http://***:***@proxy.example.invalid:8080" {
		t.Fatalf("GET /api/settings global_proxy=%v, want masked", gotSettings["global_proxy"])
	}
	if gotSettings["web_search_proxy"] != "http://***:***@ws-proxy.example.invalid:8081" {
		t.Fatalf("GET /api/settings web_search_proxy=%v, want masked", gotSettings["web_search_proxy"])
	}
	if gotSettings["llm_records_retention_days"] != float64(7) ||
		gotSettings["llm_usage_retention_days"] != float64(7) ||
		gotSettings["server_logs_retention_days"] != float64(7) ||
		gotSettings["retention_prune_interval_minutes"] != float64(45) ||
		gotSettings["llm_record_max_capture_bytes"] != float64(65536) ||
		gotSettings["archive_include_llm_records"] != false {
		t.Fatalf("GET /api/settings missing or mismatched retention/archive fields: %v", gotSettings)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var r1, r2, r3 int
		_ = m.pg.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE session_id=$1`, tag).Scan(&r1)
		_ = m.pg.QueryRow(`SELECT COUNT(*) FROM llm_usage WHERE profile_name=$1`, tag).Scan(&r2)
		_ = m.pg.QueryRow(`SELECT COUNT(*) FROM server_logs WHERE tag=$1`, tag).Scan(&r3)
		if r1 == 0 && r2 == 0 && r3 == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("background retention pruner did not prune expired rows after enabling retention settings")
}
