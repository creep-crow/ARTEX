package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func TestTrafficPresetsHTTPCRUD(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	h := s.Handler()
	token, adminUser := testAuthToken(t, s, db.RoleAdmin)

	do := func(method, path string, body any) (int, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// List includes built-in presets.
	code, listed := do(http.MethodGet, "/api/traffic/presets", nil)
	if code != http.StatusOK || listed["presets"] == nil {
		t.Fatalf("list status=%d body=%v", code, listed)
	}
	presets := listed["presets"].([]any)
	var builtinID int64
	for _, raw := range presets {
		p := raw.(map[string]any)
		if p["builtin"] == true {
			builtinID = int64(p["id"].(float64))
			break
		}
	}
	if builtinID <= 0 {
		t.Fatalf("expected seeded built-in preset in %v", presets)
	}

	// Built-in preset cannot be deleted or patched directly (403).
	if code, _ = do(http.MethodDelete, fmt.Sprintf("/api/traffic/presets/%d", builtinID), nil); code != http.StatusForbidden {
		t.Fatalf("delete builtin status=%d, want 403", code)
	}
	if code, _ = do(http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", builtinID), map[string]any{"name": "hacked"}); code != http.StatusForbidden {
		t.Fatalf("patch builtin status=%d, want 403", code)
	}

	// Create custom preset.
	name := fmt.Sprintf("Target API %d", time.Now().UnixNano())
	code, created := do(http.MethodPost, "/api/traffic/presets", map[string]any{
		"name":        name,
		"description": "Custom API view",
		"filters": map[string]any{
			"hide_static":    true,
			"in_scope":       true,
			"mime_types":     []string{"json"},
			"exclude_hosts":  []string{"cdn.acme.com"},
			"exclude_status": []string{"304"},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id := int64(created["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTrafficFilterPreset(id, adminUser.ID) })
	if created["visibility"] != "private" || created["owner"] != adminUser.ID {
		t.Fatalf("expected default private visibility owned by %s, got %v", adminUser.ID, created)
	}

	// Duplicate name -> 409.
	if code, _ = do(http.MethodPost, "/api/traffic/presets", map[string]any{"name": " " + name + " "}); code != http.StatusConflict {
		t.Fatalf("duplicate status=%d, want 409", code)
	}

	// Rename custom preset -> 200.
	newName := name + " renamed"
	code, patched := do(http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", id), map[string]any{"name": newName})
	if code != http.StatusOK || patched["name"] != newName {
		t.Fatalf("patch status=%d body=%v", code, patched)
	}

	// Delete custom preset -> 200.
	code, deleted := do(http.MethodDelete, fmt.Sprintf("/api/traffic/presets/%d", id), nil)
	if code != http.StatusOK || int64(deleted["deleted"].(float64)) != id {
		t.Fatalf("delete status=%d body=%v", code, deleted)
	}
}

func TestTrafficPresetsOwnerVisibilityAndDeletionHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	h := s.Handler()

	aliceToken, aliceUser := testAuthToken(t, s, db.RoleOperator)
	bobToken, bobUser := testAuthToken(t, s, db.RoleOperator)

	doRaw := func(tok, method, path string, body any) (int, string, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		raw := rec.Body.String()
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, raw, out
	}

	const fakeQuery = "FAKE_API_KEY_ALICE_7741"
	const fakeBody = "FAKE_BODY_SECRET_ALICE_5520"
	name := fmt.Sprintf("Alice Secret Search %d", time.Now().UnixNano())

	// 1. Alice creates a preset without specifying visibility -> defaults to private.
	code, _, created := doRaw(aliceToken, http.MethodPost, "/api/traffic/presets", map[string]any{
		"name":        name,
		"description": "Contains fictional sensitive strings",
		"filters": map[string]any{
			"q":           fakeQuery,
			"body":        fakeBody,
			"hide_static": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id := int64(created["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTrafficFilterPreset(id, aliceUser.ID) })
	if created["visibility"] != "private" || created["owner"] != aliceUser.ID {
		t.Fatalf("unexpected owner/visibility: %v", created)
	}

	// 2. Alice sees her private preset; Bob must NOT see it or its sensitive strings.
	code, aliceRaw, _ := doRaw(aliceToken, http.MethodGet, "/api/traffic/presets", nil)
	if code != http.StatusOK || !bytes.Contains([]byte(aliceRaw), []byte(fakeQuery)) {
		t.Fatalf("expected alice to see her private preset, code=%d", code)
	}
	code, bobRaw, _ := doRaw(bobToken, http.MethodGet, "/api/traffic/presets", nil)
	if code != http.StatusOK {
		t.Fatalf("bob list status=%d", code)
	}
	if bytes.Contains([]byte(bobRaw), []byte(fakeQuery)) || bytes.Contains([]byte(bobRaw), []byte(fakeBody)) || bytes.Contains([]byte(bobRaw), []byte(name)) {
		t.Fatalf("bob must not see alice's private preset or sensitive strings: %s", bobRaw)
	}

	// 3. Bob cannot PATCH or DELETE Alice's private preset (404).
	if code, _, _ = doRaw(bobToken, http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", id), map[string]any{"name": "hijack"}); code != http.StatusNotFound {
		t.Fatalf("bob patch private status=%d, want 404", code)
	}
	if code, _, _ = doRaw(bobToken, http.MethodDelete, fmt.Sprintf("/api/traffic/presets/%d", id), nil); code != http.StatusNotFound {
		t.Fatalf("bob delete private status=%d, want 404", code)
	}

	// 3.5. Bob can create and rename private presets with the same name as Alice's private preset,
	// while built-in preset names remain reserved (409).
	code, _, bobCreated := doRaw(bobToken, http.MethodPost, "/api/traffic/presets", map[string]any{
		"name":        name,
		"description": "Bob's private copy with same name",
		"filters":     map[string]any{"hide_static": true},
	})
	if code != http.StatusCreated {
		t.Fatalf("bob create same-named private preset status=%d body=%v", code, bobCreated)
	}
	bobSameID := int64(bobCreated["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTrafficFilterPreset(bobSameID, bobUser.ID) })

	if code, _, _ = doRaw(bobToken, http.MethodPost, "/api/traffic/presets", map[string]any{
		"name":       "隐藏静态资源",
		"visibility": "private",
	}); code != http.StatusConflict {
		t.Fatalf("bob create with builtin name status=%d, want 409", code)
	}

	// 4. Alice explicitly shares the preset -> Bob can now view it, cannot promote a same-named
	// private preset to shared (409), still gets 403 on PATCH/DELETE, and can save his own private copy.
	code, _, patched := doRaw(aliceToken, http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", id), map[string]any{"visibility": "shared"})
	if code != http.StatusOK || patched["visibility"] != "shared" {
		t.Fatalf("alice share status=%d body=%v", code, patched)
	}
	if code, _, _ = doRaw(bobToken, http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", bobSameID), map[string]any{"visibility": "shared"}); code != http.StatusConflict {
		t.Fatalf("bob promote conflicting shared preset status=%d, want 409", code)
	}
	code, bobRaw, _ = doRaw(bobToken, http.MethodGet, "/api/traffic/presets", nil)
	if code != http.StatusOK || !bytes.Contains([]byte(bobRaw), []byte(name)) {
		t.Fatalf("expected bob to see shared preset, code=%d body=%s", code, bobRaw)
	}
	if code, _, _ = doRaw(bobToken, http.MethodPatch, fmt.Sprintf("/api/traffic/presets/%d", id), map[string]any{"name": "hijack"}); code != http.StatusForbidden {
		t.Fatalf("bob patch shared status=%d, want 403", code)
	}
	if code, _, _ = doRaw(bobToken, http.MethodDelete, fmt.Sprintf("/api/traffic/presets/%d", id), nil); code != http.StatusForbidden {
		t.Fatalf("bob delete shared status=%d, want 403", code)
	}
	copyName := name + " (副本)"
	code, _, bobCopy := doRaw(bobToken, http.MethodPost, "/api/traffic/presets", map[string]any{
		"name":       copyName,
		"visibility": "private",
		"filters":    map[string]any{"hide_static": true},
	})
	if code != http.StatusCreated || bobCopy["owner"] != bobUser.ID {
		t.Fatalf("bob save own copy of shared preset status=%d body=%v", code, bobCopy)
	}
	bobCopyID := int64(bobCopy["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTrafficFilterPreset(bobCopyID, bobUser.ID) })

	// 5. Alice deletes the preset -> neither Alice nor Bob sees the preset or sensitive strings anymore.
	if code, _, _ = doRaw(aliceToken, http.MethodDelete, fmt.Sprintf("/api/traffic/presets/%d", id), nil); code != http.StatusOK {
		t.Fatalf("alice delete status=%d, want 200", code)
	}
	_, aliceRaw, _ = doRaw(aliceToken, http.MethodGet, "/api/traffic/presets", nil)
	_, bobRaw, _ = doRaw(bobToken, http.MethodGet, "/api/traffic/presets", nil)
	if bytes.Contains([]byte(aliceRaw), []byte(fakeQuery)) || bytes.Contains([]byte(bobRaw), []byte(fakeQuery)) {
		t.Fatalf("deleted preset sensitive text leaked after delete")
	}
}

func TestTrafficPresetsLegacyAdminMigrationHTTP(t *testing.T) {
	s, h, _, _ := newIsolatedRBACTestServer(t)

	legacyHash, err := bcrypt.GenerateFromPassword([]byte("LegacyAdmin!2026"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting("auth.password_hash", string(legacyHash)); err != nil {
		t.Fatal(err)
	}

	legacyName := fmt.Sprintf("HTTP Legacy Preset %d", time.Now().UnixNano())
	var legacyID int64
	if err := s.m.pg.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, 'legacy preset', false, '', 'private', '{"hide_static":true}'::jsonb)
RETURNING id`, legacyName, strings.ToLower(legacyName)).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}

	// Migrate legacy admin via HTTP endpoint.
	suffix := time.Now().UnixNano()
	migBody, _ := json.Marshal(map[string]any{
		"username":         fmt.Sprintf("legacy_admin_%d", suffix),
		"email":            fmt.Sprintf("legacy_admin_%d@example.invalid", suffix),
		"display_name":     "Legacy Admin",
		"current_password": "LegacyAdmin!2026",
	})
	migReq := httptest.NewRequest(http.MethodPost, "/api/auth/migrate", bytes.NewReader(migBody))
	migReq.Header.Set("Content-Type", "application/json")
	migRec := httptest.NewRecorder()
	h.ServeHTTP(migRec, migReq)
	if migRec.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/migrate status=%d body=%s", migRec.Code, migRec.Body.String())
	}
	var migResp struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(migRec.Body.Bytes(), &migResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(migResp.User.ID, "usr-") {
		t.Fatalf("expected real usr-* admin ID, got %q", migResp.User.ID)
	}
	var sessionCookie *http.Cookie
	for _, c := range migRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected %s cookie from /api/auth/migrate", sessionCookieName)
	}

	// Migrated admin can list and update the claimed private preset.
	listReq := httptest.NewRequest(http.MethodGet, "/api/traffic/presets", nil)
	listReq.AddCookie(sessionCookie)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), legacyName) || !strings.Contains(listRec.Body.String(), migResp.User.ID) {
		t.Fatalf("migrated admin list status=%d body=%s", listRec.Code, listRec.Body.String())
	}

	// A separate operator must not see the migrated private preset.
	opToken, _ := testAuthToken(t, s, db.RoleOperator)
	opReq := httptest.NewRequest(http.MethodGet, "/api/traffic/presets", nil)
	opReq.Header.Set("Authorization", "Bearer "+opToken)
	opRec := httptest.NewRecorder()
	h.ServeHTTP(opRec, opReq)
	if opRec.Code != http.StatusOK || strings.Contains(opRec.Body.String(), legacyName) {
		t.Fatalf("operator must not see migrated admin's private preset: status=%d body=%s", opRec.Code, opRec.Body.String())
	}
}

func TestGetTrafficWithExclusionsHideStaticAndInScope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	h := s.Handler()
	token := testAdminToken(t, s)

	tr := m.Traffic()
	if tr == nil {
		t.Fatal("expected traffic store to be initialized")
	}
	seed := []struct {
		id, host, method, path, url, ct string
		status                          int
	}{
		{"t-1", "api.acme.test", "GET", "/v1/orders", "https://api.acme.test/v1/orders", "application/json", 200},
		{"t-2", "cdn.acme.test", "GET", "/logo.png", "https://cdn.acme.test/logo.png", "image/png", 200},
		{"t-3", "api.acme.test", "GET", "/v1/cache", "https://api.acme.test/v1/cache", "application/json", 304},
		{"t-4", "outside.other.test", "GET", "/v1/orders", "https://outside.other.test/v1/orders", "application/json", 200},
	}
	for i, r := range seed {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, r.id, i+1, r.host, r.method, r.path, r.url, r.status, r.ct, 0, 128, ""); err != nil {
			t.Fatal(err)
		}
	}

	task, err := m.pg.CreateTask("traffic-scope-http", "in-scope traffic filter test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })

	assets := m.pg.Assets()
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "api.acme.test", "target api", "manual"); err != nil {
		t.Fatal(err)
	}

	get := func(path string) (int, int, []any) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		ex, _ := out["exchanges"].([]any)
		return rec.Code, int(out["total"].(float64)), ex
	}

	// Backward compatibility: no new params returns all 4 exchanges.
	code, total, ex := get("/api/traffic?page=0&size=50")
	if code != http.StatusOK || total != 4 || len(ex) != 4 {
		t.Fatalf("unfiltered got code=%d total=%d len=%d", code, total, len(ex))
	}

	// hide_static + exclude_status=304 + in_scope=1&scope_task_id=<id> returns only t-1.
	q := fmt.Sprintf("/api/traffic?page=0&size=50&hide_static=1&exclude_status=304&in_scope=1&scope_task_id=%d", task.ID)
	code, total, ex = get(q)
	if code != http.StatusOK || total != 1 || len(ex) != 1 {
		t.Fatalf("filtered got code=%d total=%d len=%d", code, total, len(ex))
	}
	first := ex[0].(map[string]any)
	if first["id"] != "t-1" {
		t.Fatalf("got exchange id=%v, want t-1", first["id"])
	}

	// POST /api/traffic/query keeps sensitive search terms in the JSON body (never in the request URL).
	const fakeQuery = "orders"
	const fakeSensitiveToken = "FAKE_SENSITIVE_QUERY a+b&c=d/e"
	postQuery := func(payload map[string]any) (int, int, []any, string) {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/query", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		exList, _ := out["exchanges"].([]any)
		var totalCount int
		if v, ok := out["total"].(float64); ok {
			totalCount = int(v)
		}
		return rec.Code, totalCount, exList, req.URL.String()
	}

	code, total, ex, reqURL := postQuery(map[string]any{
		"page":           0,
		"size":           50,
		"q":              fakeQuery,
		"hide_static":    true,
		"exclude_status": []string{"304"},
		"in_scope":       true,
		"scope_task_id":  task.ID,
	})
	if code != http.StatusOK || total != 1 || len(ex) != 1 || ex[0].(map[string]any)["id"] != "t-1" {
		t.Fatalf("POST /api/traffic/query filtered got code=%d total=%d len=%d", code, total, len(ex))
	}
	if reqURL != "/api/traffic/query" {
		t.Fatalf("expected clean request URL /api/traffic/query, got %q", reqURL)
	}

	code, total, _, reqURL = postQuery(map[string]any{
		"page": 0,
		"size": 50,
		"q":    fakeSensitiveToken,
		"body": fakeSensitiveToken,
	})
	if code != http.StatusOK || total != 0 {
		t.Fatalf("POST /api/traffic/query sensitive non-match got code=%d total=%d", code, total)
	}
	for _, needle := range []string{fakeSensitiveToken, url.QueryEscape(fakeSensitiveToken), url.PathEscape(fakeSensitiveToken)} {
		if strings.Contains(reqURL, needle) {
			t.Fatalf("request URL %q must not contain sensitive term %q", reqURL, needle)
		}
	}

	// Invalid JSON returns 400.
	badReq := httptest.NewRequest(http.MethodPost, "/api/traffic/query", strings.NewReader("{bad json"))
	badReq.Header.Set("Authorization", "Bearer "+token)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON status=%d, want 400", badRec.Code)
	}
}
