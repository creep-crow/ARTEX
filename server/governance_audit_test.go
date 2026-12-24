package server

import (
	"bytes"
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

func createGovernanceAuditTestToken(t *testing.T, d *db.DB, username, email, displayName, role, sessID string) string {
	t.Helper()
	user, err := d.CreateUser("", username, email, displayName, role, "$2a$10$abcdefghijklmnopqrstuv", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM user_sessions WHERE user_id = $1`, user.ID)
		_, _ = d.Exec(`DELETE FROM users WHERE id = $1`, user.ID)
	})
	token, err := generateOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUserSessionWithTokenHash(sessID, user.ID, hashSessionToken(token), time.Now().UTC().Add(time.Hour), "test-agent", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	return token
}

func TestGovernanceAuditAndRevocationHTTP(t *testing.T) {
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

	tag := fmt.Sprintf("govhttp-%d", time.Now().UnixNano())
	actor := "admin.bob." + tag + "@example.invalid"
	role := db.RoleAdmin
	token := createGovernanceAuditTestToken(t, d, "admin-bob-"+tag, actor, "Admin Bob", role, "ses-"+tag)

	doJSON := func(method, path string, payload any, auth bool) *httptest.ResponseRecorder {
		var body []byte
		if payload != nil {
			var err error
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create an intercept rule with reason.
	rec := doJSON(http.MethodPost, "/api/intercept/rules", map[string]any{
		"name":         "http-rule-" + tag,
		"match_target": "tool_input",
		"match_type":   "string",
		"pattern":      "rm -rf /var/" + tag,
		"action":       "deny",
		"message":      "block destructive command",
		"priority":     10,
		"enabled":      true,
		"reason":       "initial policy rollout",
	}, true)
	if rec.Code != 200 {
		t.Fatalf("create rule failed: %d %s", rec.Code, rec.Body.String())
	}
	var created db.InterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE rule_id = $1`, created.ID)
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id = $1`, created.ID)
	})

	// Insert a historical intercept_pending row referencing this rule.
	if _, err := d.CreateDecidedIntercept(created.ID, 0, "task-"+tag, "agent", "Bash", []byte(`{"command":"rm -rf /var/test"}`), "denied", "matched rule"); err != nil {
		t.Fatal(err)
	}

	// 2. Revoke the rule via POST /api/intercept/rules/{id}/revoke with explicit reason.
	revokeReason := "superseded by stricter enterprise rule"
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/intercept/rules/%d/revoke", created.ID), map[string]any{
		"reason": revokeReason,
	}, true)
	if rec.Code != 200 {
		t.Fatalf("revoke rule failed: %d %s", rec.Code, rec.Body.String())
	}
	var revokeResp struct {
		Deleted int64            `json:"deleted"`
		Revoked bool             `json:"revoked"`
		Rule    db.InterceptRule `json:"rule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &revokeResp); err != nil {
		t.Fatal(err)
	}
	revoked := revokeResp.Rule
	if !revokeResp.Revoked || revoked.Status != db.RuleStatusRevoked || revoked.Enabled || revoked.RevokedBy != actor || revoked.RevocationReason != revokeReason {
		t.Fatalf("unexpected revoked rule response: %+v", revokeResp)
	}

	// 3. Verify intercept_pending.rule_id foreign key is preserved.
	var fkRuleID *int64
	if err := d.QueryRow(`SELECT rule_id FROM intercept_pending WHERE task_id = $1 LIMIT 1`, "task-"+tag).Scan(&fkRuleID); err != nil {
		t.Fatal(err)
	}
	if fkRuleID == nil || *fkRuleID != created.ID {
		t.Fatalf("expected intercept_pending.rule_id=%d to be preserved, got %v", created.ID, fkRuleID)
	}

	// 4. Query GET /api/governance/audit-events and verify both created and revoked events.
	rec = doJSON(http.MethodGet, fmt.Sprintf("/api/governance/audit-events?resource_type=intercept_rule&resource_id=%d&actor=%s", created.ID, actor), nil, true)
	if rec.Code != 200 {
		t.Fatalf("list audit events failed: %d %s", rec.Code, rec.Body.String())
	}
	var auditResp struct {
		Events []db.GovernanceAuditEvent `json:"events"`
		Total  int                       `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	if auditResp.Total != 2 || len(auditResp.Events) != 2 {
		t.Fatalf("expected 2 audit events (created + revoked), got total=%d events=%d", auditResp.Total, len(auditResp.Events))
	}
	revEv := auditResp.Events[0] // newest first
	if revEv.Action != "rule.revoked" || revEv.Actor != actor || revEv.ActorRole != role || revEv.Reason != revokeReason {
		t.Fatalf("unexpected revoke audit event: %+v", revEv)
	}
	if !strings.Contains(string(revEv.BeforeSnapshot), `"status":"active"`) || !strings.Contains(string(revEv.AfterSnapshot), `"status":"revoked"`) {
		t.Fatalf("expected status active->revoked in snapshots: before=%s after=%s", string(revEv.BeforeSnapshot), string(revEv.AfterSnapshot))
	}

	// 5. Verify GET /api/governance/audit-events requires auth, enforces RBAC
	// (reviewer & admin allowed, operator denied), and rejects write methods.
	if rec := doJSON(http.MethodGet, "/api/governance/audit-events", nil, false); rec.Code != 401 {
		t.Fatalf("expected 401 for unauthenticated audit list, got %d", rec.Code)
	}
	reviewerTok, _ := testAuthToken(t, s, db.RoleReviewer)
	operatorTok, operatorUser := testAuthToken(t, s, db.RoleOperator)
	doWithToken := func(tok, method, path string, payload any) *httptest.ResponseRecorder {
		var body []byte
		if payload != nil {
			var err error
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := doWithToken(reviewerTok, http.MethodGet, "/api/governance/audit-events", nil); rec.Code != 200 {
		t.Fatalf("expected 200 for reviewer audit list, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doWithToken(operatorTok, http.MethodGet, "/api/governance/audit-events", nil); rec.Code != 403 {
		t.Fatalf("expected 403 for operator audit list, got %d %s", rec.Code, rec.Body.String())
	}
	// Verify operator-scoped governance mutation records the actual logged-in operator email & role.
	tk, err := d.CreateTask("gov-task-"+tag, "gov-audit-rbac", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := tk.ID
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_intercept_rules WHERE task_id = $1`, taskID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id = $1`, taskID)
	})
	opRuleRec := doWithToken(operatorTok, http.MethodPost, fmt.Sprintf("/api/tasks/%d/intercept-rules", taskID), map[string]any{
		"action":  "block",
		"kind":    "fuzzy_domain",
		"pattern": "*.op-" + tag + ".example",
		"note":    "operator scope rule",
		"enabled": true,
		"reason":  "operator scoped block",
	})
	if opRuleRec.Code != 200 {
		t.Fatalf("operator create task intercept rule failed: %d %s", opRuleRec.Code, opRuleRec.Body.String())
	}
	var opRule struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(opRuleRec.Body.Bytes(), &opRule); err != nil {
		t.Fatal(err)
	}
	opAuditRec := doWithToken(reviewerTok, http.MethodGet, fmt.Sprintf("/api/governance/audit-events?resource_type=task_intercept_rule&resource_id=task:%d:rule:%d", taskID, opRule.ID), nil)
	if opAuditRec.Code != 200 {
		t.Fatalf("reviewer query operator audit event failed: %d %s", opAuditRec.Code, opAuditRec.Body.String())
	}
	var opAuditResp struct {
		Events []db.GovernanceAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(opAuditRec.Body.Bytes(), &opAuditResp); err != nil {
		t.Fatal(err)
	}
	if len(opAuditResp.Events) != 1 || opAuditResp.Events[0].Actor != operatorUser.Email || opAuditResp.Events[0].ActorRole != db.RoleOperator {
		t.Fatalf("expected governance audit actor=%q role=%q, got %+v", operatorUser.Email, db.RoleOperator, opAuditResp.Events)
	}
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := doJSON(method, "/api/governance/audit-events", map[string]any{"reason": "tamper"}, true)
		if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
			t.Fatalf("expected 405/404 for %s /api/governance/audit-events, got %d", method, rec.Code)
		}
	}

	// 6. Verify built-in asset rule requires reason to disable or revoke via HTTP.
	var builtinID int64
	if err := d.QueryRow(`
		INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin, status)
		VALUES(TRUE, 'fuzzy_domain', $1, 'http builtin test', TRUE, 'active')
		RETURNING id`,
		"*."+tag+".edu",
	).Scan(&builtinID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE id = $1`, builtinID)
	})

	if rec := doJSON(http.MethodPost, fmt.Sprintf("/api/asset-intercept/rules/%d/toggle", builtinID), map[string]any{"enabled": false}, true); rec.Code != 400 {
		t.Fatalf("expected 400 when disabling builtin asset rule without reason, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodDelete, fmt.Sprintf("/api/asset-intercept/rules/%d", builtinID), nil, true); rec.Code != 400 {
		t.Fatalf("expected 400 when revoking builtin asset rule without reason, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPost, fmt.Sprintf("/api/asset-intercept/rules/%d/revoke", builtinID), map[string]any{"reason": "approved maintenance window"}, true); rec.Code != 200 {
		t.Fatalf("expected 200 when revoking builtin asset rule with reason, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSettingsAtomicValidationAndRetentionAuditHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Snapshot and restore touched settings keys so tests leave no leaked DB state.
	touchedKeys := []string{
		settingNotifyEnabled,
		settingLLMRecordsRetentionDays,
		settingArchiveIncludeLLMRecords,
		settingLLMRecordRedactPatterns,
	}
	orig := map[string]*string{}
	for _, k := range touchedKeys {
		v, ok, err := d.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			val := v
			orig[k] = &val
		} else {
			orig[k] = nil
		}
	}
	t.Cleanup(func() {
		for _, k := range touchedKeys {
			if orig[k] == nil {
				_, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, k)
			} else {
				_ = d.SetSetting(k, *orig[k])
			}
		}
	})

	if err := d.SetSetting(settingNotifyEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(settingLLMRecordsRetentionDays, "14"); err != nil {
		t.Fatal(err)
	}

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	tag := fmt.Sprintf("settings-%d", time.Now().UnixNano())
	actor := "admin.settings." + tag + "@example.invalid"
	token := createGovernanceAuditTestToken(t, d, "admin-settings-"+tag, actor, "Admin Settings", db.RoleAdmin, "ses-"+tag)

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body []byte
		if payload != nil {
			body, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Mixed request with valid notify_enabled + invalid retention days must fail with 400
	// and leave ALL settings unchanged with zero audit events written.
	rec := doJSON(http.MethodPut, "/api/settings", map[string]any{
		"notify_enabled":             true,
		"llm_records_retention_days": -5,
		"reason":                     "mixed invalid retention test",
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for invalid retention days, got %d %s", rec.Code, rec.Body.String())
	}
	if got, _, _ := d.GetSetting(settingNotifyEnabled); got != "false" {
		t.Fatalf("expected notify_enabled unchanged ('false'), got %q", got)
	}
	if got, _, _ := d.GetSetting(settingLLMRecordsRetentionDays); got != "14" {
		t.Fatalf("expected llm_records_retention_days unchanged ('14'), got %q", got)
	}
	events, total, err := d.ListGovernanceAuditEvents(t.Context(), 1, 10, db.GovernanceAuditFilter{
		ResourceType: "settings",
		Actor:        actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(events) != 0 {
		t.Fatalf("expected 0 audit events after rejected mixed settings request, got total=%d", total)
	}

	// 2. Retention-only update must persist and record governance audit with accurate before/after snapshots.
	rec = doJSON(http.MethodPut, "/api/settings", map[string]any{
		"llm_records_retention_days": 30,
		"reason":                     "extend retention to 30 days",
	})
	if rec.Code != 200 {
		t.Fatalf("expected 200 for retention-only update, got %d %s", rec.Code, rec.Body.String())
	}
	if got, _, _ := d.GetSetting(settingLLMRecordsRetentionDays); got != "30" {
		t.Fatalf("expected llm_records_retention_days updated to '30', got %q", got)
	}
	events, total, err = d.ListGovernanceAuditEvents(t.Context(), 1, 10, db.GovernanceAuditFilter{
		ResourceType: "settings",
		Actor:        actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(events) != 1 {
		t.Fatalf("expected 1 audit event for retention-only update, got total=%d", total)
	}
	var beforeSnap, afterSnap map[string]string
	if err := json.Unmarshal(events[0].BeforeSnapshot, &beforeSnap); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(events[0].AfterSnapshot, &afterSnap); err != nil {
		t.Fatal(err)
	}
	if beforeSnap[settingLLMRecordsRetentionDays] != "14" || afterSnap[settingLLMRecordsRetentionDays] != "30" {
		t.Fatalf("unexpected retention audit snapshots: before=%s after=%s", string(events[0].BeforeSnapshot), string(events[0].AfterSnapshot))
	}

	// 3. Updating a missing LLM profile via HTTP must return 404 and write no audit event.
	rec = doJSON(http.MethodPost, "/api/llm/profiles", map[string]any{
		"id":       987654322,
		"name":     "Ghost HTTP " + tag,
		"format":   "openai",
		"base_url": "https://api.example.invalid/v1",
		"model":    "gpt-4o-mini",
		"reason":   "stale window save",
	})
	if rec.Code != 404 {
		t.Fatalf("expected 404 for missing LLM profile update, got %d %s", rec.Code, rec.Body.String())
	}
	profEvents, profTotal, err := d.ListGovernanceAuditEvents(t.Context(), 1, 10, db.GovernanceAuditFilter{
		ResourceType: "llm_profile",
		ResourceID:   "987654322",
		Actor:        actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if profTotal != 0 || len(profEvents) != 0 {
		t.Fatalf("expected 0 audit events for 404 profile update, got total=%d", profTotal)
	}
}

func TestGovernanceAuditHalfOpenTimezoneDateFilterHTTP(t *testing.T) {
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

	tag := fmt.Sprintf("tz-%d", time.Now().UnixNano())
	actor := "tz.auditor." + tag + "@example.invalid"
	token := createGovernanceAuditTestToken(t, d, "tz-auditor-"+tag, actor, "TZ Auditor", db.RoleAdmin, "ses-"+tag)

	cst := time.FixedZone("Asia/Shanghai", 8*3600)
	samples := []struct {
		id string
		ts time.Time
	}{
		{"before-midnight", time.Date(2026, 12, 20, 23, 59, 59, 0, cst)},
		{"start-midnight", time.Date(2026, 12, 21, 0, 0, 0, 0, cst)},
		{"beijing-0100", time.Date(2026, 12, 21, 1, 0, 0, 0, cst)},
		{"next-midnight", time.Date(2026, 12, 22, 0, 0, 0, 0, cst)},
		{"next-0100", time.Date(2026, 12, 22, 1, 0, 0, 0, cst)},
	}
	for _, sample := range samples {
		tx, err := d.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.InsertGovernanceAuditEventTx(t.Context(), tx, db.GovernanceAuditEvent{
			ResourceType: "settings",
			ResourceID:   sample.id + "-" + tag,
			Action:       "config.updated",
			Actor:        actor,
			ActorRole:    "admin",
			DecidedAt:    sample.ts,
			Reason:       sample.id,
		}); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// Half-open [2026-12-21T00:00:00+08:00, 2026-12-22T00:00:00+08:00)
	fromParam := time.Date(2026, 12, 21, 0, 0, 0, 0, cst).UTC().Format(time.RFC3339)
	toBeforeParam := time.Date(2026, 12, 22, 0, 0, 0, 0, cst).UTC().Format(time.RFC3339)
	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/governance/audit-events?actor=%s&from=%s&to_before=%s", actor, fromParam, toBeforeParam), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Events []db.GovernanceAuditEvent `json:"events"`
		Total  int                       `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 2 || len(resp.Events) != 2 {
		t.Fatalf("expected exactly 2 Beijing 2026-12-21 events, got total=%d events=%+v", resp.Total, resp.Events)
	}
	gotReasons := map[string]bool{}
	for _, ev := range resp.Events {
		gotReasons[ev.Reason] = true
	}
	if !gotReasons["start-midnight"] || !gotReasons["beijing-0100"] {
		t.Fatalf("expected start-midnight and beijing-0100, got %+v", gotReasons)
	}
}

func TestGovernanceAuditReadRedactsLegacyAndNewRowsHTTP(t *testing.T) {
	_, tempDSN, drop := createDisposableTestDB(t, "gov_audit_redact")
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("%v", err)
		}
	})
	d, err := db.Open(tempDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close disposable test db: %v", err)
		}
	})

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	h := s.Handler()

	tag := fmt.Sprintf("govredact-%d", time.Now().UnixNano())
	actor := "reviewer." + tag + "@example.invalid"
	token := createGovernanceAuditTestToken(t, d, "reviewer-"+tag, actor, "Reviewer", db.RoleReviewer, "ses-"+tag)

	// --- Read path 1: GET /api/governance/audit-events ---
	// 1a. Insert a legacy unredacted row directly via SQL (bypassing Go write redaction)
	// to simulate pre-existing immutable rows in governance_audit_events.
	legacyEventID := "evt-legacy-" + tag
	legacyBefore := `{"id":7001,"name":"SYNTH-RULE-7001","pattern":"^curl.*api_key=SYNTHETIC_PRIVATE_PLACEHOLDER$","message":"Bearer PRIVATE_SAMPLE_TOKEN_0001","rationale":"legacy rationale Bearer PRIVATE_SAMPLE_TOKEN_0001","justification":"legacy justification api_key=SYNTHETIC_PRIVATE_PLACEHOLDER","revocation_reason":"password=SYNTHETIC_PRIVATE_PLACEHOLDER"}`
	legacyAfter := `{"id":7001,"name":"SYNTH-RULE-7001","pattern":"^curl.*Bearer PRIVATE_SAMPLE_TOKEN_0001$","message":"api_key=SYNTHETIC_PRIVATE_PLACEHOLDER","rationale":"after rationale api_key=SYNTHETIC_PRIVATE_PLACEHOLDER","justification":"after justification Bearer PRIVATE_SAMPLE_TOKEN_0001","revocation_reason":"Bearer PRIVATE_SAMPLE_TOKEN_0001"}`
	if _, err := d.Exec(`
		INSERT INTO governance_audit_events(
			event_id, resource_type, resource_id, action, actor, actor_role, reason, before_snapshot, after_snapshot
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb)`,
		legacyEventID, "intercept_rule", "legacy-"+tag, "rule.revoked",
		actor, db.RoleAdmin, "legacy rationale Bearer PRIVATE_SAMPLE_TOKEN_0001 justification api_key=SYNTHETIC_PRIVATE_PLACEHOLDER",
		legacyBefore, legacyAfter,
	); err != nil {
		t.Fatalf("insert legacy audit event row: %v", err)
	}

	// 1b. Insert a new governance_audit_events row via InsertGovernanceAuditEventTx with synthetic rationale/justification.
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.InsertGovernanceAuditEventTx(t.Context(), tx, db.GovernanceAuditEvent{
		EventID:      "evt-new-" + tag,
		ResourceType: "intercept_rule",
		ResourceID:   "legacy-" + tag,
		Action:       "rule.updated",
		Actor:        actor,
		ActorRole:    db.RoleAdmin,
		Reason:       "new rationale Bearer PRIVATE_SAMPLE_TOKEN_0001 justification api_key=SYNTHETIC_PRIVATE_PLACEHOLDER",
	}); err != nil {
		_ = tx.Rollback()
		t.Fatalf("InsertGovernanceAuditEventTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/governance/audit-events?resource_id=legacy-"+tag, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/governance/audit-events: got %d %s", rec.Code, rec.Body.String())
	}

	bodyStr := rec.Body.String()
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER"} {
		if strings.Contains(bodyStr, secret) {
			t.Fatalf("/api/governance/audit-events leaked %q in response: %s", secret, bodyStr)
		}
	}
	var resp struct {
		Events []db.GovernanceAuditEvent `json:"events"`
		Total  int                       `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Total != 2 || len(resp.Events) != 2 {
		t.Fatalf("expected 2 audit events (legacy + new), got total=%d len=%d", resp.Total, len(resp.Events))
	}
	for _, ev := range resp.Events {
		if ev.Actor != actor || ev.ActorRole != db.RoleAdmin {
			t.Errorf("audit event actor attribution lost: actor=%q role=%q", ev.Actor, ev.ActorRole)
		}
		if !strings.Contains(ev.Reason, "[REDACTED]") {
			t.Errorf("expected redacted reason for %s, got %q", ev.EventID, ev.Reason)
		}
		if ev.EventID == legacyEventID {
			if !json.Valid(ev.BeforeSnapshot) || !json.Valid(ev.AfterSnapshot) {
				t.Errorf("expected valid JSON snapshots, before=%s after=%s", string(ev.BeforeSnapshot), string(ev.AfterSnapshot))
			}
			if !strings.Contains(string(ev.BeforeSnapshot), "[REDACTED]") || !strings.Contains(string(ev.AfterSnapshot), "[REDACTED]") {
				t.Errorf("expected [REDACTED] in legacy snapshots, before=%s after=%s", string(ev.BeforeSnapshot), string(ev.AfterSnapshot))
			}
		}
	}

	// Verify legacy row in governance_audit_events was NOT rewritten in place.
	var storedLegacyEventReason string
	if err := d.QueryRow(`SELECT reason FROM governance_audit_events WHERE event_id=$1`, legacyEventID).Scan(&storedLegacyEventReason); err != nil {
		t.Fatalf("query legacy governance_audit_events row: %v", err)
	}
	if !strings.Contains(storedLegacyEventReason, "PRIVATE_SAMPLE_TOKEN_0001") {
		t.Fatalf("legacy governance_audit_events row should remain immutable in DB, got %q", storedLegacyEventReason)
	}

	// --- Read path 2: GET /api/audit/governance ---
	// 2a. Insert a legacy unredacted row directly via SQL into governance_audit_logs
	// (simulating pre-existing immutable audit history containing raw rationale & justification).
	legacyLogResourceID := "legacy-approval-" + tag
	legacyLogActorID := "usr-legacy-" + tag
	legacyLogActorEmail := "legacy.reviewer." + tag + "@example.invalid"
	legacyLogDetail := `{"decision":"allowed","rationale":"SYNTH-LEGACY-9101 Bearer PRIVATE_SAMPLE_TOKEN_0001","justification":"SYNTH-LEGACY-9101 api_key=SYNTHETIC_PRIVATE_PLACEHOLDER","headers":{"Cookie":["synthetic_session=REVIEW_SYNTH_1"],"X-Api-Key":["REVIEW_SYNTH_2"]}}`
	if _, err := d.Exec(`
		INSERT INTO governance_audit_logs(actor_id, actor_email, actor_role, action, resource_type, resource_id, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
		legacyLogActorID, legacyLogActorEmail, db.RoleReviewer,
		"approval.allowed", "intercept_pending", legacyLogResourceID, legacyLogDetail,
	); err != nil {
		t.Fatalf("insert legacy governance_audit_logs row: %v", err)
	}

	// 2b. Append a new governance_audit_logs row via the live approval decision endpoint
	// (POST /api/intercept/pending/{id}/decide -> s.recordAudit -> db.RecordGovernanceAudit -> marshalAuditDetail).
	rule, err := d.CreateInterceptRule("SYNTH-GOV-LOG Rule", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatalf("CreateInterceptRule: %v", err)
	}
	pendingID, err := d.CreateInterceptPending(rule.ID, 0, "task-"+tag, "worker", "Bash", []byte(`{"command":"echo ok"}`), "rule ask", nil)
	if err != nil {
		t.Fatalf("CreateInterceptPending: %v", err)
	}
	decideBody, _ := json.Marshal(map[string]any{
		"decision":      "allowed",
		"rationale":     "SYNTH-NEW-9102 Bearer PRIVATE_SAMPLE_TOKEN_0001",
		"justification": "SYNTH-NEW-9102 api_key=SYNTHETIC_PRIVATE_PLACEHOLDER",
	})
	decReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), bytes.NewReader(decideBody))
	decReq.Header.Set("Content-Type", "application/json")
	decReq.Header.Set("Authorization", "Bearer "+token)
	decRec := httptest.NewRecorder()
	h.ServeHTTP(decRec, decReq)
	if decRec.Code != 200 {
		t.Fatalf("POST /api/intercept/pending/%d/decide: got %d %s", pendingID, decRec.Code, decRec.Body.String())
	}

	// Verify the newly appended row in governance_audit_logs was scrubbed BEFORE append.
	var storedNewDetail []byte
	var storedNewActorEmail, storedNewActorRole string
	if err := d.QueryRow(`
		SELECT actor_email, actor_role, detail
		FROM governance_audit_logs
		WHERE resource_type='intercept_pending' AND resource_id=$1
		ORDER BY id DESC LIMIT 1`,
		fmt.Sprintf("%d", pendingID),
	).Scan(&storedNewActorEmail, &storedNewActorRole, &storedNewDetail); err != nil {
		t.Fatalf("query newly appended governance_audit_logs row: %v", err)
	}
	if storedNewActorEmail != actor || storedNewActorRole != db.RoleReviewer {
		t.Fatalf("new audit log actor attribution lost: email=%q role=%q", storedNewActorEmail, storedNewActorRole)
	}
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER"} {
		if strings.Contains(string(storedNewDetail), secret) {
			t.Fatalf("newly appended governance_audit_logs.detail leaked %q before read: %s", secret, string(storedNewDetail))
		}
	}
	if !strings.Contains(string(storedNewDetail), "[REDACTED]") || !strings.Contains(string(storedNewDetail), "SYNTH-NEW-9102") {
		t.Fatalf("unexpected newly appended governance_audit_logs.detail: %s", string(storedNewDetail))
	}

	// Query GET /api/audit/governance and verify BOTH legacy and new entries are scrubbed with intact actor attribution.
	logReq := httptest.NewRequest(http.MethodGet, "/api/audit/governance?limit=50", nil)
	logReq.Header.Set("Authorization", "Bearer "+token)
	logRec := httptest.NewRecorder()
	h.ServeHTTP(logRec, logReq)
	if logRec.Code != 200 {
		t.Fatalf("GET /api/audit/governance: got %d %s", logRec.Code, logRec.Body.String())
	}
	logBody := logRec.Body.String()
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER", "REVIEW_SYNTH_1", "REVIEW_SYNTH_2"} {
		if strings.Contains(logBody, secret) {
			t.Fatalf("GET /api/audit/governance leaked %q in response: %s", secret, logBody)
		}
	}
	var logResp struct {
		Entries []db.GovernanceAuditLog `json:"entries"`
	}
	if err := json.Unmarshal(logRec.Body.Bytes(), &logResp); err != nil {
		t.Fatalf("unmarshal /api/audit/governance response: %v", err)
	}
	var foundLegacy, foundNew bool
	pendingResID := fmt.Sprintf("%d", pendingID)
	for _, entry := range logResp.Entries {
		switch entry.ResourceID {
		case legacyLogResourceID:
			foundLegacy = true
			if entry.ActorID != legacyLogActorID || entry.ActorEmail != legacyLogActorEmail || entry.ActorRole != db.RoleReviewer {
				t.Errorf("legacy log actor attribution lost: %+v", entry)
			}
			if !json.Valid(entry.Detail) || !strings.Contains(string(entry.Detail), "[REDACTED]") || !strings.Contains(string(entry.Detail), "SYNTH-LEGACY-9101") {
				t.Errorf("unexpected redacted legacy log detail: %s", string(entry.Detail))
			}
		case pendingResID:
			foundNew = true
			if entry.ActorID == "" || entry.ActorEmail != actor || entry.ActorRole != db.RoleReviewer {
				t.Errorf("new approval log actor attribution lost: %+v", entry)
			}
			if !json.Valid(entry.Detail) || !strings.Contains(string(entry.Detail), "[REDACTED]") || !strings.Contains(string(entry.Detail), "SYNTH-NEW-9102") {
				t.Errorf("unexpected redacted new approval log detail: %s", string(entry.Detail))
			}
		}
	}
	if !foundLegacy || !foundNew {
		t.Fatalf("expected both legacy (%v) and new (%v) governance_audit_logs entries in response", foundLegacy, foundNew)
	}

	// Verify legacy row in governance_audit_logs was NOT rewritten in place.
	var storedLegacyLogDetail string
	if err := d.QueryRow(`SELECT detail::text FROM governance_audit_logs WHERE resource_id=$1`, legacyLogResourceID).Scan(&storedLegacyLogDetail); err != nil {
		t.Fatalf("query legacy governance_audit_logs row: %v", err)
	}
	if !strings.Contains(storedLegacyLogDetail, "PRIVATE_SAMPLE_TOKEN_0001") {
		t.Fatalf("legacy governance_audit_logs row should remain immutable in DB, got %q", storedLegacyLogDetail)
	}
}
