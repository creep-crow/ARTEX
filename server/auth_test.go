package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestLoadOrCreateJWTKeyFailsClosedWhenLegacyKeyUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0000 permission enforcement requires non-root POSIX environment")
	}
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	legacyPath := filepath.Join(dataDir, jwtKeyFilename)
	origKey := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(legacyPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(legacyPath, 0o600) })

	if _, err := loadOrCreateJWTKey(keyDir, dataDir); err == nil {
		t.Fatalf("expected error when legacy %s is unreadable, got nil", legacyPath)
	}
	if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); !os.IsNotExist(err) {
		t.Fatalf("must not generate a replacement key when legacy key is unreadable")
	}
}

func TestLoadOrCreateJWTKeyMigratesReadableLegacyKeyPreservingMode(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	legacyPath := filepath.Join(dataDir, jwtKeyFilename)
	origKey := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey() error = %v", err)
	}
	if string(got) != origKey {
		t.Fatalf("migrated key = %q, want %q", string(got), origKey)
	}
	newPath := filepath.Join(keyDir, jwtKeyFilename)
	info, err := os.Stat(newPath)
	if err != nil {
		t.Fatalf("stat migrated key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("migrated key mode = %04o, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("expected legacy key %s to be removed after migration", legacyPath)
	}
}

func TestLoadOrCreateJWTKeyFailsClosedWhenLegacyKeyCorrupted(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace_only", "   \n\t  "},
		{"truncated", "short-corrupted-key"},
		{"padded_short", "   short-key   \n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyDir := t.TempDir()
			dataDir := t.TempDir()
			legacyPath := filepath.Join(dataDir, jwtKeyFilename)
			if err := os.WriteFile(legacyPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := loadOrCreateJWTKey(keyDir, dataDir); err == nil {
				t.Fatalf("expected error for corrupted legacy key %q, got nil", tc.content)
			}

			gotLegacy, err := os.ReadFile(legacyPath)
			if err != nil {
				t.Fatalf("corrupted legacy key must be preserved on failure, read err: %v", err)
			}
			if string(gotLegacy) != tc.content {
				t.Fatalf("legacy key content modified: got %q, want %q", string(gotLegacy), tc.content)
			}
			if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); !os.IsNotExist(err) {
				t.Fatalf("must not create or silently replace key at %s when legacy key is invalid", filepath.Join(keyDir, jwtKeyFilename))
			}
		})
	}
}

func TestLoadOrCreateJWTKeyFailsClosedWhenExistingKeyCorrupted(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace_only", "   \n"},
		{"truncated", "truncated-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyDir := t.TempDir()
			dataDir := t.TempDir()
			keyPath := filepath.Join(keyDir, jwtKeyFilename)
			if err := os.WriteFile(keyPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := loadOrCreateJWTKey(keyDir, dataDir); err == nil {
				t.Fatalf("expected error for corrupted existing key %q, got nil", tc.content)
			}

			got, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatalf("corrupted existing key must be preserved on failure, read err: %v", err)
			}
			if string(got) != tc.content {
				t.Fatalf("existing key was silently overwritten: got %q, want %q", string(got), tc.content)
			}
		})
	}
}

func TestLoadOrCreateJWTKeyGeneratesNewKeyWhenMissing(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()

	first, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey() error = %v", err)
	}
	if len(first) != minJWTKeyLen {
		t.Fatalf("generated key len = %d, want %d", len(first), minJWTKeyLen)
	}
	second, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("second loadOrCreateJWTKey() error = %v", err)
	}
	if string(second) != string(first) {
		t.Fatalf("subsequent load returned different key")
	}
}

func TestAuthLogoutFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req = req.WithContext(withActor(req.Context(), Actor{
		ID:        "usr-1",
		Username:  "alice",
		Email:     "alice@example.invalid",
		Role:      "admin",
		SessionID: "ses-1",
	}))
	w := httptest.NewRecorder()
	s.authLogout(w, req)

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 when session revocation fails; body=%s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("must not clear %s cookie when server-side revocation fails: %+v", sessionCookieName, c)
		}
	}
}

func TestSessionCookieLogoutAndPasswordChangeRevocation(t *testing.T) {
	s, h := newRBACTestServer(t)
	tok, user := testAuthToken(t, s, "admin")

	// Set a real bcrypt password for change-password testing.
	rec := doAuthJSON(t, h, tok, "PATCH", "/api/users/"+user.ID, map[string]any{
		"password": "InitialPass!2026",
	})
	if rec.Code != 200 {
		t.Fatalf("set password status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Login over forwarded HTTPS -> Secure + HttpOnly + SameSite=Lax cookie.
	loginReq := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user.Email+`","password":"InitialPass!2026"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != 200 {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	if strings.Contains(loginRec.Body.String(), `"token"`) {
		t.Fatalf("login response must not leak raw token in JSON: %s", loginRec.Body.String())
	}
	var loginCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			loginCookie = c
			break
		}
	}
	if loginCookie == nil || !loginCookie.HttpOnly || !loginCookie.Secure || loginCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected Secure HttpOnly SameSite=Lax cookie, got %+v", loginCookie)
	}

	// Logout revokes session and clears cookie; replay returns 401.
	logoutReq := httptest.NewRequest("POST", "/api/auth/logout", nil)
	logoutReq.AddCookie(loginCookie)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != 200 {
		t.Fatalf("logout status=%d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	var cleared bool
	for _, c := range logoutRec.Result().Cookies() {
		if c.Name == sessionCookieName && c.MaxAge < 0 && c.HttpOnly {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("expected logout to clear %s cookie, got %+v", sessionCookieName, logoutRec.Result().Cookies())
	}
	replayReq := httptest.NewRequest("GET", "/api/auth/me", nil)
	replayReq.AddCookie(loginCookie)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != 401 {
		t.Fatalf("replaying logged-out session returned %d, want 401", replayRec.Code)
	}

	// Login again, change password -> revokes all sessions and clears cookie.
	loginReq2 := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user.Email+`","password":"InitialPass!2026"}`))
	loginReq2.Header.Set("Content-Type", "application/json")
	loginRec2 := httptest.NewRecorder()
	h.ServeHTTP(loginRec2, loginReq2)
	if loginRec2.Code != 200 {
		t.Fatalf("second login status=%d body=%s", loginRec2.Code, loginRec2.Body.String())
	}
	var cookie2 *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie2 = c
			break
		}
	}
	if cookie2 == nil {
		t.Fatalf("second login missing cookie")
	}
	cpReq := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"InitialPass!2026","new_password":"RotatedPass!2026"}`))
	cpReq.Header.Set("Content-Type", "application/json")
	cpReq.AddCookie(cookie2)
	cpRec := httptest.NewRecorder()
	h.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != 200 {
		t.Fatalf("change-password status=%d body=%s", cpRec.Code, cpRec.Body.String())
	}
	replayReq2 := httptest.NewRequest("GET", "/api/auth/me", nil)
	replayReq2.AddCookie(cookie2)
	replayRec2 := httptest.NewRecorder()
	h.ServeHTTP(replayRec2, replayReq2)
	if replayRec2.Code != 401 {
		t.Fatalf("replaying session after password change returned %d, want 401", replayRec2.Code)
	}
}
