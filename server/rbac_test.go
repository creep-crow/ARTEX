package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

const isolatedAuthTestDSNEnv = "ARTEX_TEST_PG_DSN"

var isolatedServerAuthSchemaSeq atomic.Uint64

// isolatedAuthTestDSN returns the explicitly configured disposable test DSN.
// It never falls back to ARTEX_PG_DSN or the application config file so
// destructive auth tests cannot delete accounts in an existing database.
func isolatedAuthTestDSN() (string, error) {
	dsn := strings.TrimSpace(os.Getenv(isolatedAuthTestDSNEnv))
	if dsn == "" {
		return "", fmt.Errorf("%s is not set", isolatedAuthTestDSNEnv)
	}
	return dsn, nil
}

func withSearchPath(baseDSN, schema string) (string, error) {
	u, err := url.Parse(baseDSN)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func newIsolatedRBACTestServer(t *testing.T) (*Server, http.Handler, string, string) {
	t.Helper()
	baseDSN, err := isolatedAuthTestDSN()
	if err != nil {
		t.Skipf("skipping destructive auth test (%v): set %s to a disposable PostgreSQL database", err, isolatedAuthTestDSNEnv)
	}
	adminConn, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("isolated test postgres open failed (%v)", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Skipf("isolated test postgres unavailable (%v)", err)
	}

	schema := fmt.Sprintf("artex_srv_auth_test_%d_%d", time.Now().UnixNano(), isolatedServerAuthSchemaSeq.Add(1))
	if _, err := adminConn.Exec(`CREATE SCHEMA ` + schema); err != nil {
		_ = adminConn.Close()
		t.Fatalf("create isolated schema %s: %v", schema, err)
	}
	// Registered first so it runs LAST (after m.Close()).
	t.Cleanup(func() {
		if _, err := adminConn.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop isolated schema %s: %v", schema, err)
		}
		_ = adminConn.Close()
	})

	isolatedDSN, err := withSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatalf("build isolated DSN: %v", err)
	}
	td := t.TempDir()
	m, err := newManagerWithDSN(td, "", isolatedDSN, "isolated test schema "+schema)
	if err != nil {
		t.Fatalf("open isolated test manager (schema %s): %v", schema, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	var curSchema string
	if err := m.pg.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("check current_schema: %v", err)
	}
	if curSchema != schema {
		t.Fatalf("isolated server DB current_schema=%q, want %q", curSchema, schema)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td)
	return s, s.Handler(), baseDSN, schema
}

func newRBACTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	td := t.TempDir()
	m, err := NewManager(td, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, td)
	return s, s.Handler()
}

func doAuthJSON(t *testing.T, h http.Handler, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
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

func TestAllProtectedRoutesDeclareExplicitPolicies(t *testing.T) {
	s := &Server{}
	rr := s.buildAPIRouter()
	policies := rr.RoutePolicies()
	if len(policies) < 259 {
		t.Fatalf("expected at least 259 protected routes with explicit policies, got %d", len(policies))
	}
	for pattern, roles := range policies {
		if len(roles) == 0 {
			t.Fatalf("route %q has empty role policy", pattern)
		}
		for _, r := range roles {
			if !db.ValidRole(r) {
				t.Fatalf("route %q has invalid role %q", pattern, r)
			}
		}
	}
	wantExplicitPolicies := map[string][]string{
		"GET /api/audit/governance":                         {db.RoleAdmin, db.RoleReviewer},
		"GET /api/governance/audit-events":                  {db.RoleAdmin, db.RoleReviewer},
		"POST /api/intercept/rules/{id}/revoke":             {db.RoleAdmin},
		"POST /api/asset-intercept/rules/{id}/revoke":       {db.RoleAdmin},
		"POST /api/tasks/{id}/intercept-rules/{rid}/revoke": {db.RoleAdmin},
		"GET /api/llm/pricing":                              {db.RoleAdmin, db.RoleOperator, db.RoleReviewer},
		"PUT /api/llm/pricing":                              {db.RoleAdmin},
		"GET /api/intercept/history/export":                 {db.RoleAdmin, db.RoleReviewer},
		"POST /api/assets/import":                           {db.RoleAdmin, db.RoleOperator},
		"GET /api/traffic/presets":                          {db.RoleAdmin, db.RoleOperator, db.RoleReviewer},
		"POST /api/traffic/presets":                         {db.RoleAdmin, db.RoleOperator},
		"PATCH /api/traffic/presets/{id}":                   {db.RoleAdmin, db.RoleOperator},
		"DELETE /api/traffic/presets/{id}":                  {db.RoleAdmin, db.RoleOperator},
		"GET /api/traffic/rewrite-rules":                    {db.RoleAdmin, db.RoleOperator, db.RoleReviewer},
		"POST /api/traffic/rewrite-rules":                   {db.RoleAdmin},
		"PUT /api/traffic/rewrite-rules/{id}":               {db.RoleAdmin},
		"DELETE /api/traffic/rewrite-rules/{id}":            {db.RoleAdmin},
		"POST /api/traffic/rewrite-rules/{id}/toggle":       {db.RoleAdmin},
		"POST /api/traffic/rewrite-rules/{id}/reveal":       {db.RoleAdmin},
		"POST /api/traffic/rewrite-rules/reorder":           {db.RoleAdmin},
		"GET /api/tasks/{id}/rewrite-rules":                 {db.RoleAdmin, db.RoleOperator, db.RoleReviewer},
		"POST /api/tasks/{id}/rewrite-rules":                {db.RoleAdmin, db.RoleOperator},
		"PUT /api/tasks/{id}/rewrite-rules/{rid}":           {db.RoleAdmin, db.RoleOperator},
		"DELETE /api/tasks/{id}/rewrite-rules/{rid}":        {db.RoleAdmin, db.RoleOperator},
		"POST /api/tasks/{id}/rewrite-rules/{rid}/toggle":   {db.RoleAdmin, db.RoleOperator},
		"POST /api/tasks/{id}/rewrite-rules/{rid}/reveal":   {db.RoleAdmin, db.RoleOperator},
		"POST /api/tasks/{id}/rewrite-rules/reorder":        {db.RoleAdmin, db.RoleOperator},
	}
	for pattern, want := range wantExplicitPolicies {
		got, ok := policies[pattern]
		if !ok {
			t.Fatalf("missing explicit role policy for %q", pattern)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("route %q policy = %v, want %v", pattern, got, want)
		}
	}
}

func TestDenyByDefaultRejectsRouteWithoutRolePolicy(t *testing.T) {
	s := &Server{}
	rr := s.buildAPIRouter()
	// Register a route directly on mux WITHOUT calling rr.Handle or rr.Public.
	rr.mux.HandleFunc("GET /api/unregistered-policy-probe", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"leaked": true})
	})
	h := s.requireAuth(rr)
	adminTok := testAdminToken(t, s)

	rec := doAuthJSON(t, h, adminTok, "GET", "/api/unregistered-policy-probe", nil)
	if rec.Code != 403 {
		t.Fatalf("unprotected route without explicit policy returned %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
}

func syntheticTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature"))
	return header + "." + payload + "." + sig
}

func TestLegacyARTEXTokenRejected(t *testing.T) {
	_, h := newRBACTestServer(t)
	now := time.Now()
	legacyTok := syntheticTestJWT(t, map[string]any{
		"sub": "ARTEX",
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	rec := doAuthJSON(t, h, legacyTok, "GET", "/api/tasks", nil)
	if rec.Code != 401 {
		t.Fatalf("legacy ARTEX JWT returned %d, want 401; body=%s", rec.Code, rec.Body.String())
	}
}

func TestLegacyMigrationAndMultiUserLoginFlow(t *testing.T) {
	s, h, _, _ := newIsolatedRBACTestServer(t)
	pg := s.m.pg
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM user_sessions`)
		_, _ = pg.Exec(`DELETE FROM users`)
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
	}
	cleanup()
	t.Cleanup(cleanup)

	// Seed legacy auth.password_hash
	legacyHash, err := bcrypt.GenerateFromPassword([]byte("LegacyPass!2026"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(authPassKey, string(legacyHash)); err != nil {
		t.Fatal(err)
	}

	// Status reports needs_migration=true
	rec := doAuthJSON(t, h, "", "GET", "/api/auth/status", nil)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var st struct {
		Initialized    bool `json:"initialized"`
		NeedsMigration bool `json:"needs_migration"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.Initialized || !st.NeedsMigration {
		t.Fatalf("status=%+v, want initialized=false needs_migration=true", st)
	}

	// /api/auth/init must be rejected (cannot overwrite legacy credential)
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/init", map[string]any{
		"username": "attacker",
		"email":    "attacker@example.invalid",
		"password": "NewPassword123!",
	})
	if rec.Code != 403 {
		t.Fatalf("init during legacy migration returned %d, want 403", rec.Code)
	}

	// /api/auth/login with legacy ARTEX must be rejected
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/login", map[string]any{
		"username": "ARTEX",
		"password": "LegacyPass!2026",
	})
	if rec.Code != 403 {
		t.Fatalf("login before migration returned %d, want 403", rec.Code)
	}

	// Migrate cleanly preserving existing password
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/migrate", map[string]any{
		"username":         "lead.admin",
		"email":            "lead.admin@example.invalid",
		"display_name":     "Lead Admin",
		"current_password": "LegacyPass!2026",
	})
	if rec.Code != 200 {
		t.Fatalf("migrate status=%d body=%s", rec.Code, rec.Body.String())
	}

	// After migration, legacy ARTEX login is rejected with 401
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/login", map[string]any{
		"username": "ARTEX",
		"password": "LegacyPass!2026",
	})
	if rec.Code != 401 {
		t.Fatalf("post-migration ARTEX login returned %d, want 401", rec.Code)
	}

	// Login with email and original password succeeds
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/login", map[string]any{
		"username": "lead.admin@example.invalid",
		"password": "LegacyPass!2026",
	})
	if rec.Code != 200 {
		t.Fatalf("email login status=%d body=%s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		OK    bool    `json:"ok"`
		Token string  `json:"token"`
		User  db.User `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if !loginResp.OK || loginResp.Token != "" || loginResp.User.Role != db.RoleAdmin || loginResp.User.Email != "lead.admin@example.invalid" {
		t.Fatalf("unexpected login response (token must not be exposed in JSON): %+v", loginResp)
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", sessionCookieName, sessionCookie)
	}

	// /api/auth/me returns authoritative identity via HttpOnly cookie
	meReq := httptest.NewRequest("GET", "/api/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, meReq)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "lead.admin@example.invalid") || !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("auth/me status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Query-string ?token= must be rejected to prevent credential leakage in URLs/logs
	rec = doAuthJSON(t, h, "", "GET", "/api/auth/me?token="+sessionCookie.Value, nil)
	if rec.Code != 401 {
		t.Fatalf("?token= query param returned %d, want 401", rec.Code)
	}
}

func TestRBACLeastPrivilegeEnforcement(t *testing.T) {
	s, h := newRBACTestServer(t)
	reviewerTok, _ := testAuthToken(t, s, db.RoleReviewer)
	operatorTok, _ := testAuthToken(t, s, db.RoleOperator)
	adminTok, _ := testAuthToken(t, s, db.RoleAdmin)

	adminOnlyRoutes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/users", nil},
		{"POST", "/api/users", map[string]any{"username": "x", "email": "x@example.invalid", "role": "reviewer", "password": "password123"}},
		{"PUT", "/api/settings", map[string]any{"llm_record": false}},
		{"POST", "/api/intercept/rules", map[string]any{"name": "r1"}},
		{"DELETE", "/api/intercept/rules/999999", nil},
		{"POST", "/api/intercept/rules/999999/revoke", map[string]any{"reason": "test"}},
		{"DELETE", "/api/asset-intercept/rules/999999", nil},
		{"POST", "/api/asset-intercept/rules/999999/revoke", map[string]any{"reason": "test"}},
		{"DELETE", "/api/tasks/1/intercept-rules/999999", nil},
		{"POST", "/api/tasks/1/intercept-rules/999999/revoke", map[string]any{"reason": "test"}},
		{"PUT", "/api/agents/worker/prompt", map[string]any{"template": "hi"}},
		{"PUT", "/api/llm/pricing", map[string]any{"pricing": []any{}}},
		{"POST", "/api/traffic/rewrite-rules", map[string]any{"name": "global-rw"}},
		{"DELETE", "/api/traffic/rewrite-rules/999999", nil},
		{"POST", "/api/traffic/rewrite-rules/999999/reveal", nil},
		{"POST", "/api/traffic/rewrite-rules/reorder", map[string]any{"ids": []int64{}}},
	}

	for _, tc := range adminOnlyRoutes {
		if rec := doAuthJSON(t, h, reviewerTok, tc.method, tc.path, tc.body); rec.Code != 403 {
			t.Errorf("reviewer %s %s = %d, want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if rec := doAuthJSON(t, h, operatorTok, tc.method, tc.path, tc.body); rec.Code != 403 {
			t.Errorf("operator %s %s = %d, want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Reviewer cannot mutate tasks, assets, traffic presets, rewrite rules, or triage findings
	if rec := doAuthJSON(t, h, reviewerTok, "POST", "/api/tasks", map[string]any{"goal": "test"}); rec.Code != 403 {
		t.Errorf("reviewer POST /api/tasks = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "POST", "/api/assets/import", map[string]any{}); rec.Code != 403 {
		t.Errorf("reviewer POST /api/assets/import = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "POST", "/api/traffic/presets", map[string]any{"name": "rev"}); rec.Code != 403 {
		t.Errorf("reviewer POST /api/traffic/presets = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "POST", "/api/tasks/1/rewrite-rules", map[string]any{"name": "rev"}); rec.Code != 403 {
		t.Errorf("reviewer POST /api/tasks/1/rewrite-rules = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "POST", "/api/tasks/1/rewrite-rules/999999/reveal", nil); rec.Code != 403 {
		t.Errorf("reviewer POST /api/tasks/1/rewrite-rules/999999/reveal = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/traffic/presets", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/traffic/presets = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/traffic/rewrite-rules", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/traffic/rewrite-rules = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "PATCH", "/api/exploration/findings/1", map[string]any{"status": "confirmed"}); rec.Code != 403 {
		t.Errorf("reviewer PATCH finding = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/exploration/findings", nil); rec.Code == 403 || rec.Code == 401 {
		t.Errorf("reviewer GET findings = %d, want allowed", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/audit/governance", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/audit/governance = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, adminTok, "GET", "/api/audit/governance", nil); rec.Code != 200 {
		t.Errorf("admin GET /api/audit/governance = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, operatorTok, "GET", "/api/audit/governance", nil); rec.Code != 403 {
		t.Errorf("operator GET /api/audit/governance = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/governance/audit-events", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/governance/audit-events = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, adminTok, "GET", "/api/governance/audit-events", nil); rec.Code != 200 {
		t.Errorf("admin GET /api/governance/audit-events = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, operatorTok, "GET", "/api/governance/audit-events", nil); rec.Code != 403 {
		t.Errorf("operator GET /api/governance/audit-events = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/intercept/history/export?format=json", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/intercept/history/export = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, adminTok, "GET", "/api/intercept/history/export?format=json", nil); rec.Code != 200 {
		t.Errorf("admin GET /api/intercept/history/export = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, operatorTok, "GET", "/api/intercept/history/export?format=json", nil); rec.Code != 403 {
		t.Errorf("operator GET /api/intercept/history/export = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, reviewerTok, "GET", "/api/llm/pricing", nil); rec.Code != 200 {
		t.Errorf("reviewer GET /api/llm/pricing = %d, want 200", rec.Code)
	}
	if rec := doAuthJSON(t, h, operatorTok, "GET", "/api/llm/pricing", nil); rec.Code != 200 {
		t.Errorf("operator GET /api/llm/pricing = %d, want 200", rec.Code)
	}

	// Operator cannot self-approve pending intercepts (separation of duties)
	if rec := doAuthJSON(t, h, operatorTok, "POST", "/api/intercept/pending/999999/decide", map[string]any{"decision": "allowed"}); rec.Code != 403 {
		t.Errorf("operator POST decide = %d, want 403", rec.Code)
	}

	// Admin can access user listing
	if rec := doAuthJSON(t, h, adminTok, "GET", "/api/users", nil); rec.Code != 200 {
		t.Errorf("admin GET /api/users = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestSyntheticReviewerApprovalAttributionAndPromptAttribution(t *testing.T) {
	s, h := newRBACTestServer(t)
	pg := s.m.pg
	adminTok, adminUser := testAuthToken(t, s, db.RoleAdmin)

	// Create synthetic reviewer matching Scenario 2 & Acceptance Criterion 5
	const synthID = "usr-synth-reviewer-01"
	const synthEmail = "reviewer.alice@example.invalid"
	_, _ = pg.Exec(`DELETE FROM users WHERE id=$1 OR LOWER(email)=LOWER($2)`, synthID, synthEmail)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, synthID) })

	rec := doAuthJSON(t, h, adminTok, "POST", "/api/users", map[string]any{
		"id":           synthID,
		"username":     "reviewer.alice",
		"email":        synthEmail,
		"display_name": "Alice Reviewer",
		"role":         db.RoleReviewer,
		"password":     "ReviewerPass!2026",
	})
	if rec.Code != 201 {
		t.Fatalf("create synthetic reviewer status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Sign in as synthetic reviewer using email
	rec = doAuthJSON(t, h, "", "POST", "/api/auth/login", map[string]any{
		"username": synthEmail,
		"password": "ReviewerPass!2026",
	})
	if rec.Code != 200 {
		t.Fatalf("reviewer login status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reviewerToken string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			reviewerToken = c.Value
			break
		}
	}
	if reviewerToken == "" {
		t.Fatalf("reviewer login missing %s cookie", sessionCookieName)
	}

	// Create a pending approval and have reviewer.alice deny it with justification
	pendingID, err := pg.CreateInterceptPending(0, 0, "apr-synth-20261221-0001", "worker", "Bash", []byte(`{"cmd":"echo test"}`), "manual review required", &db.InterceptAudit{
		InitialAction:   "ask",
		UserMessage:     "review request apr-synth-20261221-0001",
		ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID) })

	const justification = "Denied apr-synth-20261221-0001: exceeds approved review scope"
	rec = doAuthJSON(t, h, reviewerToken, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), map[string]any{
		"decision":      "denied",
		"justification": justification,
	})
	if rec.Code != 200 {
		t.Fatalf("reviewer decide status=%d body=%s", rec.Code, rec.Body.String())
	}

	detail, err := pg.GetInterceptDetail(pendingID)
	if err != nil || detail == nil {
		t.Fatalf("GetInterceptDetail: detail=%v err=%v", detail, err)
	}
	if detail.Status != "denied" || detail.DecidedByID != synthID || detail.DecidedByEmail != synthEmail || detail.DecidedByRole != db.RoleReviewer || detail.DecisionJustification != justification || detail.DecidedAt == nil {
		t.Fatalf("unexpected approval attribution: status=%q id=%q email=%q role=%q just=%q at=%v",
			detail.Status, detail.DecidedByID, detail.DecidedByEmail, detail.DecidedByRole, detail.DecisionJustification, detail.DecidedAt)
	}
	if detail.Audit == nil || detail.Audit.DecidedByID != synthID || detail.Audit.DecidedByEmail != synthEmail || detail.Audit.DecidedByRole != db.RoleReviewer {
		t.Fatalf("unexpected audit json attribution: %+v", detail.Audit)
	}

	// Deactivate synthetic reviewer -> active token immediately invalidated, historical attribution preserved
	inactive := false
	rec = doAuthJSON(t, h, adminTok, "PATCH", "/api/users/"+synthID, map[string]any{"is_active": inactive})
	if rec.Code != 200 {
		t.Fatalf("deactivate reviewer status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doAuthJSON(t, h, reviewerToken, "GET", "/api/auth/me", nil)
	if rec.Code != 401 {
		t.Fatalf("deactivated reviewer token returned %d, want 401", rec.Code)
	}
	// Historical attribution still intact
	detailAfter, err := pg.GetInterceptDetail(pendingID)
	if err != nil || detailAfter == nil || detailAfter.DecidedByID != synthID || detailAfter.DecidedByEmail != synthEmail {
		t.Fatalf("historical attribution lost after deactivation: %+v", detailAfter)
	}

	// Prompt update persists verified admin actor ID and role (never "ui")
	ag, err := pg.GetAgentByKey("worker")
	if err != nil || ag == nil {
		t.Fatalf("GetAgentByKey(worker): %v %v", ag, err)
	}
	oldPrompt, _ := pg.CurrentPrompt(ag.ID)
	t.Cleanup(func() {
		if oldPrompt != "" {
			_, _ = pg.SavePrompt(ag.ID, oldPrompt, "restore", "test")
		}
	})
	rec = doAuthJSON(t, h, adminTok, "PUT", "/api/agents/worker/prompt", map[string]any{
		"template": "Updated prompt body for attribution test",
		"note":     "rbac attribution check",
	})
	if rec.Code != 200 {
		t.Fatalf("PUT prompt status=%d body=%s", rec.Code, rec.Body.String())
	}
	versions, err := pg.ListPromptVersions(ag.ID)
	if err != nil || len(versions) == 0 {
		t.Fatalf("ListPromptVersions: %v len=%d", err, len(versions))
	}
	latest := versions[0]
	if latest.UpdatedBy == "ui" || latest.UpdatedByID != adminUser.ID || latest.UpdatedByRole != db.RoleAdmin {
		t.Fatalf("prompt attribution mismatch: by=%q id=%q role=%q want id=%q role=%q",
			latest.UpdatedBy, latest.UpdatedByID, latest.UpdatedByRole, adminUser.ID, db.RoleAdmin)
	}
}

func TestUserManagementHTTPFailClosedOnAuditFailure(t *testing.T) {
	s, h := newRBACTestServer(t)
	pg := s.m.pg
	adminTok, adminUser := testAuthToken(t, s, db.RoleAdmin)
	targetTok, targetUser := testAuthToken(t, s, db.RoleReviewer)

	t.Cleanup(func() {
		pg.SetGovernanceAuditLogWriteHook(nil)
		_, _ = pg.Exec(`DELETE FROM user_sessions WHERE user_id=$1`, targetUser.ID)
		_, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, targetUser.ID)
	})

	boom := errors.New("injected governance_audit_logs write error")
	pg.SetGovernanceAuditLogWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditLogInput) error {
		return boom
	})

	// 1. POST /api/users fails with 500 and rolls back user creation.
	newID := fmt.Sprintf("usr-http-rb-%d", time.Now().UnixNano())
	rec := doAuthJSON(t, h, adminTok, "POST", "/api/users", map[string]any{
		"id":       newID,
		"username": "http.rb." + fmt.Sprintf("%d", time.Now().UnixNano()),
		"email":    fmt.Sprintf("http.rb.%d@example.invalid", time.Now().UnixNano()),
		"role":     db.RoleOperator,
		"password": "Password!123",
	})
	if rec.Code != 500 {
		t.Fatalf("POST /api/users with audit failure = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if u, err := pg.GetUserByID(newID); err != nil || u != nil {
		t.Fatalf("expected created user rolled back, got u=%+v err=%v", u, err)
	}

	// 2. PATCH /api/users/{id} (role change) fails with 500 and rolls back role & active session.
	rec = doAuthJSON(t, h, adminTok, "PATCH", "/api/users/"+targetUser.ID, map[string]any{
		"role": db.RoleOperator,
	})
	if rec.Code != 500 {
		t.Fatalf("PATCH /api/users/{id} with audit failure = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	got, err := pg.GetUserByID(targetUser.ID)
	if err != nil || got == nil || got.Role != db.RoleReviewer {
		t.Fatalf("expected role change rolled back to reviewer, got=%+v err=%v", got, err)
	}
	// Target user's session must still work because revocation was rolled back.
	if meRec := doAuthJSON(t, h, targetTok, "GET", "/api/auth/me", nil); meRec.Code != 200 {
		t.Fatalf("expected target session to remain active after rolled-back role change, got %d", meRec.Code)
	}

	// 3. POST /api/users/{id}/revoke-sessions fails with 500 and keeps session active.
	rec = doAuthJSON(t, h, adminTok, "POST", "/api/users/"+targetUser.ID+"/revoke-sessions", nil)
	if rec.Code != 500 {
		t.Fatalf("POST /api/users/{id}/revoke-sessions with audit failure = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if meRec := doAuthJSON(t, h, targetTok, "GET", "/api/auth/me", nil); meRec.Code != 200 {
		t.Fatalf("expected target session to remain active after rolled-back revoke-sessions, got %d", meRec.Code)
	}

	// 4. DELETE /api/users/{id} fails with 500 and rolls back user deletion.
	rec = doAuthJSON(t, h, adminTok, "DELETE", "/api/users/"+targetUser.ID, nil)
	if rec.Code != 500 {
		t.Fatalf("DELETE /api/users/{id} with audit failure = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if got, err := pg.GetUserByID(targetUser.ID); err != nil || got == nil {
		t.Fatalf("expected deleted user rolled back, got=%+v err=%v", got, err)
	}

	// 5. Clear fault injection: PATCH role change and DELETE commit atomically with audit logs.
	pg.SetGovernanceAuditLogWriteHook(nil)
	rec = doAuthJSON(t, h, adminTok, "PATCH", "/api/users/"+targetUser.ID, map[string]any{
		"role": db.RoleOperator,
	})
	if rec.Code != 200 {
		t.Fatalf("PATCH /api/users/{id} after clearing hook = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	rec = doAuthJSON(t, h, adminTok, "DELETE", "/api/users/"+targetUser.ID, nil)
	if rec.Code != 200 {
		t.Fatalf("DELETE /api/users/{id} after clearing hook = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var count int
	if err := pg.QueryRow(
		`SELECT COUNT(*) FROM governance_audit_logs WHERE actor_id=$1 AND actor_email=$2 AND actor_role=$3 AND resource_id=$4 AND action IN ('user.update','user.delete')`,
		adminUser.ID, adminUser.Email, db.RoleAdmin, targetUser.ID,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected 2 governance_audit_logs entries for user.update + user.delete, got %d", count)
	}
}

func TestIsolatedRBACTestServerRequiresExplicitDSN(t *testing.T) {
	t.Setenv(isolatedAuthTestDSNEnv, "")
	t.Setenv("ARTEX_PG_DSN", "postgres://app:secret@127.0.0.1:5432/app_db?sslmode=disable")
	if dsn, err := isolatedAuthTestDSN(); err == nil || dsn != "" {
		t.Fatalf("isolatedAuthTestDSN() = (%q, %v), want empty DSN and non-nil error when %s is unset", dsn, err, isolatedAuthTestDSNEnv)
	}
}

func TestIsolatedRBACTestServerPreservesUnrelatedRecords(t *testing.T) {
	baseDSN, err := isolatedAuthTestDSN()
	if err != nil {
		t.Skipf("skipping isolated preservation test (%v)", err)
	}
	outer, err := db.Open(baseDSN)
	if err != nil {
		t.Skipf("isolated test postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = outer.Close() })

	tag := fmt.Sprintf("srv-sentinel-%d", time.Now().UnixNano())
	sentinelUserID := "usr-" + tag
	sentinelSessID := "ses-" + tag
	hash, err := bcrypt.GenerateFromPassword([]byte("sentinel-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outer.CreateUser(sentinelUserID, "sentinel_"+tag, tag+"@example.invalid", "Sentinel User", db.RoleAdmin, string(hash), true); err != nil {
		t.Fatalf("seed unrelated sentinel user in base schema: %v", err)
	}
	if _, err := outer.CreateUserSession(sentinelSessID, sentinelUserID, time.Now().UTC().Add(time.Hour), "ua", "127.0.0.1"); err != nil {
		t.Fatalf("seed unrelated sentinel session in base schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = outer.Exec(`DELETE FROM user_sessions WHERE id=$1`, sentinelSessID)
		_, _ = outer.Exec(`DELETE FROM users WHERE id=$1`, sentinelUserID)
	})

	s, _, _, _ := newIsolatedRBACTestServer(t)
	if _, err := s.m.pg.Exec(`DELETE FROM user_sessions`); err != nil {
		t.Fatalf("delete isolated user_sessions: %v", err)
	}
	if _, err := s.m.pg.Exec(`DELETE FROM users`); err != nil {
		t.Fatalf("delete isolated users: %v", err)
	}
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey); err != nil {
		t.Fatalf("delete isolated legacy setting: %v", err)
	}

	// Pre-existing unrelated records in the outer schema must remain intact.
	gotUser, err := outer.GetUserByID(sentinelUserID)
	if err != nil || gotUser == nil {
		t.Fatalf("unrelated sentinel user in base schema was altered/deleted: user=%+v err=%v", gotUser, err)
	}
	gotSess, err := outer.GetActiveSession(sentinelSessID, sentinelUserID)
	if err != nil || gotSess == nil {
		t.Fatalf("unrelated sentinel session in base schema was altered/deleted: sess=%+v err=%v", gotSess, err)
	}
}

func TestAuthMigratePreservesDBReadError(t *testing.T) {
	s, h, _, _ := newIsolatedRBACTestServer(t)
	if _, err := s.m.pg.Exec(`DROP TABLE settings`); err != nil {
		t.Fatalf("drop isolated settings table to simulate read error: %v", err)
	}

	// Direct DB layer: MigrateLegacyAdmin must return the real read error, never ErrMigrationNotNeeded.
	_, dbErr := s.m.pg.MigrateLegacyAdmin("", "migrated_admin", "migrated.admin@example.invalid", "Migrated Admin", "LegacyPass!2026", "")
	if dbErr == nil || errors.Is(dbErr, db.ErrMigrationNotNeeded) {
		t.Fatalf("MigrateLegacyAdmin on settings read failure = %v, want underlying DB error (not ErrMigrationNotNeeded)", dbErr)
	}

	// HTTP layer: /api/auth/migrate must fail closed with 5xx (503 from AuthInitState) and never map to 400 ErrMigrationNotNeeded.
	rec := doAuthJSON(t, h, "", "POST", "/api/auth/migrate", map[string]any{
		"username":         "migrated_admin",
		"email":            "migrated.admin@example.invalid",
		"display_name":     "Migrated Admin",
		"current_password": "LegacyPass!2026",
	})
	if rec.Code != 503 {
		t.Fatalf("POST /api/auth/migrate on settings read failure = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), db.ErrMigrationNotNeeded.Error()) {
		t.Fatalf("POST /api/auth/migrate masked read error as ErrMigrationNotNeeded: body=%s", rec.Body.String())
	}
}

func TestCapabilitySpecsReferenceRegisteredRoutes(t *testing.T) {
	s := &Server{}
	rr := s.buildAPIRouter()
	policies := rr.RoutePolicies()

	for capName, patterns := range CapabilityPatterns() {
		if len(patterns) == 0 {
			t.Fatalf("capability %q has no backing route patterns", capName)
		}
		for _, pattern := range patterns {
			if _, ok := policies[pattern]; !ok {
				t.Fatalf("capability %q references unregistered route pattern %q", capName, pattern)
			}
		}
	}
}

func TestCapabilityManifestDerivedFromRBACRouter(t *testing.T) {
	s := &Server{}
	rr := s.buildAPIRouter()

	wantByRole := map[string]map[string]bool{
		db.RoleAdmin: {
			"settings.write":              true,
			"updates.read":                true,
			"updates.write":               true,
			"users.manage":                true,
			"traffic.rewrite_rules.write": true,
			"governance.audit.read":       true,
			"governance.approvals.decide": true,
			"governance.rules.write":      true,
			"tasks.write":                 true,
			"tasks.rewrite_rules.write":   true,
			"assets.write":                true,
			"findings.write":              true,
			"traffic.presets.write":       true,
			"traffic.repeater.write":      true,
			"traffic.delete":              true,
			"traffic.delete_all":          true,
		},
		db.RoleOperator: {
			"settings.write":              false,
			"updates.read":                false,
			"updates.write":               false,
			"users.manage":                false,
			"traffic.rewrite_rules.write": false,
			"governance.audit.read":       false,
			"governance.approvals.decide": false,
			"governance.rules.write":      false,
			"tasks.write":                 true,
			"tasks.rewrite_rules.write":   true,
			"assets.write":                true,
			"findings.write":              true,
			"traffic.presets.write":       true,
			"traffic.repeater.write":      true,
			"traffic.delete":              true,
			"traffic.delete_all":          false,
		},
		db.RoleReviewer: {
			"settings.write":              false,
			"updates.read":                false,
			"updates.write":               false,
			"users.manage":                false,
			"traffic.rewrite_rules.write": false,
			"governance.audit.read":       true,
			"governance.approvals.decide": true,
			"governance.rules.write":      false,
			"tasks.write":                 false,
			"tasks.rewrite_rules.write":   false,
			"assets.write":                false,
			"findings.write":              false,
			"traffic.presets.write":       false,
			"traffic.repeater.write":      false,
			"traffic.delete":              false,
			"traffic.delete_all":          false,
		},
	}

	for role, want := range wantByRole {
		got := rr.Capabilities(role)
		if len(got) != len(want) {
			t.Fatalf("role %q capabilities len = %d, want %d (got=%v)", role, len(got), len(want), got)
		}
		for capName, wantVal := range want {
			if got[capName] != wantVal {
				t.Errorf("role %q capability %q = %v, want %v", role, capName, got[capName], wantVal)
			}
		}
	}

	// Mutating a route policy on rbacRouter must automatically update Capabilities(role).
	rr.routePolicies["GET /api/update/check"][db.RoleOperator] = true
	if !rr.Capabilities(db.RoleOperator)["updates.read"] {
		t.Fatalf("expected updates.read to become true for operator after policy update")
	}

	// Unknown roles must deny all capabilities.
	for capName, allowed := range rr.Capabilities("unknown") {
		if allowed {
			t.Fatalf("unknown role unexpectedly granted capability %q", capName)
		}
	}
}

func TestAuthMeReturnsCapabilitiesForAllRoles(t *testing.T) {
	s := &Server{}
	rr := s.buildAPIRouter()
	s.apiRouter = rr

	cases := []struct {
		role     string
		expected map[string]bool
	}{
		{role: db.RoleAdmin, expected: rr.Capabilities(db.RoleAdmin)},
		{role: db.RoleOperator, expected: rr.Capabilities(db.RoleOperator)},
		{role: db.RoleReviewer, expected: rr.Capabilities(db.RoleReviewer)},
	}

	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/auth/me", nil)
			req = req.WithContext(withActor(req.Context(), Actor{
				ID:          "usr-" + tc.role,
				Username:    tc.role + "_user",
				Email:       tc.role + "@example.invalid",
				DisplayName: tc.role,
				Role:        tc.role,
				SessionID:   "ses-" + tc.role,
			}))
			rec := httptest.NewRecorder()
			s.authMe(rec, req)
			if rec.Code != 200 {
				t.Fatalf("GET /api/auth/me (%s) = %d, want 200; body=%s", tc.role, rec.Code, rec.Body.String())
			}

			var body struct {
				Authenticated bool            `json:"authenticated"`
				SessionID     string          `json:"session_id"`
				User          map[string]any  `json:"user"`
				Capabilities  map[string]bool `json:"capabilities"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("unmarshal /api/auth/me response: %v", err)
			}
			if !body.Authenticated {
				t.Fatalf("authenticated = false, want true")
			}
			if body.SessionID != "ses-"+tc.role {
				t.Fatalf("session_id = %q, want %q", body.SessionID, "ses-"+tc.role)
			}
			if body.User["role"] != tc.role {
				t.Fatalf("user.role = %v, want %q", body.User["role"], tc.role)
			}
			if len(body.Capabilities) != len(tc.expected) {
				t.Fatalf("capabilities len = %d, want %d", len(body.Capabilities), len(tc.expected))
			}
			for capName, wantVal := range tc.expected {
				if body.Capabilities[capName] != wantVal {
					t.Errorf("role %q capability %q = %v, want %v", tc.role, capName, body.Capabilities[capName], wantVal)
				}
			}
		})
	}
}
