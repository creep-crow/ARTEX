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
	s := &Server{m: m, jwtKey: []byte("governance-audit-http-test-key")}
	h := s.Handler()

	tag := fmt.Sprintf("govhttp-%d", time.Now().UnixNano())
	actor := "admin.bob." + tag + "@example.invalid"
	role := db.RoleAdmin
	user, err := d.CreateUser("", "admin-bob-"+tag, actor, "Admin Bob", role, "$2a$10$abcdefghijklmnopqrstuv", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM user_sessions WHERE user_id = $1`, user.ID)
		_, _ = d.Exec(`DELETE FROM users WHERE id = $1`, user.ID)
	})
	sessID := "ses-" + tag
	if _, err := d.CreateUserSession(sessID, user.ID, time.Now().UTC().Add(time.Hour), "test-agent", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(s.jwtKey, user, sessID)
	if err != nil {
		t.Fatal(err)
	}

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
