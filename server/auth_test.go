package server

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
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

func setupAuthTestServer(t *testing.T, initialPassword string) (*Server, http.Handler) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	origHash, origOK, err := m.pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatalf("read original password hash: %v", err)
	}
	t.Cleanup(func() {
		if origOK {
			_ = m.pg.SetSetting(authPassKey, origHash)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
		}
		_, _ = m.pg.Exec(`DELETE FROM auth_sessions`)
		_, _ = m.pg.Exec(`DELETE FROM auth_audit_events`)
	})

	if initialPassword != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(initialPassword), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("bcrypt: %v", err)
		}
		if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
			t.Fatalf("SetSetting: %v", err)
		}
	} else {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
	}

	s := &Server{
		m:            m,
		loginLimiter: newLoginRateLimiter(3, time.Minute),
	}
	return s, s.Handler()
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAuthLoginSetsHttpOnlyCookieAndRejectsQueryToken(t *testing.T) {
	s, h := setupAuthTestServer(t, "correct-horse-1")

	// Login over HTTPS proxy header -> Secure cookie.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	loginReq.RemoteAddr = "198.51.100.10:43210"
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d want 200; body=%s", loginRec.Code, loginRec.Body.String())
	}
	if strings.Contains(loginRec.Body.String(), `"token"`) {
		t.Fatalf("login JSON body must not expose raw token: %s", loginRec.Body.String())
	}
	cookie := findCookie(loginRec.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Value == "" {
		t.Fatalf("expected %s Set-Cookie header, got %v", sessionCookieName, loginRec.Header().Values("Set-Cookie"))
	}
	if !cookie.HttpOnly {
		t.Fatalf("expected HttpOnly=true on session cookie")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSite=Lax, got %v", cookie.SameSite)
	}
	if !cookie.Secure {
		t.Fatalf("expected Secure=true when X-Forwarded-Proto=https")
	}

	// Verify local HTTP login sets Secure=false so local dev works.
	httpLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	httpLoginReq.RemoteAddr = "127.0.0.1:43211"
	httpLoginRec := httptest.NewRecorder()
	h.ServeHTTP(httpLoginRec, httpLoginReq)
	if httpLoginRec.Code != http.StatusOK {
		t.Fatalf("local HTTP login status=%d want 200", httpLoginRec.Code)
	}
	httpCookie := findCookie(httpLoginRec.Result().Cookies(), sessionCookieName)
	if httpCookie == nil || httpCookie.Secure {
		t.Fatalf("expected Secure=false on plain HTTP login, got %+v", httpCookie)
	}

	// Valid session cookie accesses /api/auth/me and protected routes.
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("/api/auth/me status=%d want 200; body=%s", meRec.Code, meRec.Body.String())
	}

	// Passing the valid session token via ?token= query parameter MUST return 401.
	queryReq := httptest.NewRequest(http.MethodGet, "/api/logs?token="+cookie.Value, nil)
	queryRec := httptest.NewRecorder()
	h.ServeHTTP(queryRec, queryReq)
	if queryRec.Code != http.StatusUnauthorized {
		t.Fatalf("protected route with ?token= status=%d want 401; body=%s", queryRec.Code, queryRec.Body.String())
	}

	// Audit event recorded for session creation without leaking raw token.
	events, err := s.m.pg.ListAuthAuditEvents(10)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundCreated := false
	for _, ev := range events {
		if ev.Event == "session.created" && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			foundCreated = true
		}
		if strings.Contains(ev.SessionID, cookie.Value) || strings.Contains(ev.Reason, cookie.Value) {
			t.Fatalf("audit event leaked raw session token: %+v", ev)
		}
	}
	if !foundCreated {
		t.Fatalf("expected session.created audit event for 198.51.100.10, got %+v", events)
	}
}

func TestAuthLogoutRevokesSessionAndBlocksReplay(t *testing.T) {
	s, h := setupAuthTestServer(t, "correct-horse-2")

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-2"}`))
	loginReq.RemoteAddr = "198.51.100.10:50000"
	loginReq.TLS = &tls.ConnectionState{}
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d want 200", loginRec.Code)
	}
	cookie := findCookie(loginRec.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Value == "" {
		t.Fatalf("missing session cookie")
	}

	// Logout revokes the session and clears the cookie.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.RemoteAddr = "198.51.100.10:50001"
	logoutReq.TLS = &tls.ConnectionState{}
	logoutReq.AddCookie(cookie)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status=%d want 200; body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	cleared := findCookie(logoutRec.Result().Cookies(), sessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("expected cleared cookie on logout, got %+v", cleared)
	}

	// Replay attempt with the captured cookie MUST immediately fail with 401.
	replayReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	replayReq.AddCookie(cookie)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed cookie status=%d want 401; body=%s", replayRec.Code, replayRec.Body.String())
	}

	// Structured session.revoked audit event must be written.
	events, err := s.m.pg.ListAuthAuditEvents(10)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRevoked := false
	for _, ev := range events {
		if ev.Event == "session.revoked" && ev.Reason == "user_logout" && ev.RevokedAt != nil && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("expected session.revoked(user_logout) audit event, got %+v", events)
	}
}

func TestAuthChangePasswordRevokesAllSessionsAndWritesAuditEvent(t *testing.T) {
	s, h := setupAuthTestServer(t, "old-password-123")

	login := func(ip string) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"old-password-123"}`))
		req.RemoteAddr = ip + ":51000"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login(%s) status=%d want 200; body=%s", ip, rec.Code, rec.Body.String())
		}
		c := findCookie(rec.Result().Cookies(), sessionCookieName)
		if c == nil || c.Value == "" {
			t.Fatalf("login(%s) missing cookie", ip)
		}
		return c
	}

	sessionA := login("198.51.100.10")
	sessionB := login("198.51.100.11")

	changeReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"old-password-123","new_password":"new-password-456"}`))
	changeReq.RemoteAddr = "198.51.100.10:51002"
	changeReq.Header.Set("X-Forwarded-Proto", "https")
	changeReq.AddCookie(sessionA)
	changeRec := httptest.NewRecorder()
	h.ServeHTTP(changeRec, changeReq)
	if changeRec.Code != http.StatusOK {
		t.Fatalf("change-password status=%d want 200; body=%s", changeRec.Code, changeRec.Body.String())
	}

	// Both session A and session B MUST receive 401 immediately.
	for name, c := range map[string]*http.Cookie{"sessionA": sessionA, "sessionB": sessionB} {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s after password change: status=%d want 401", name, rec.Code)
		}
	}

	// Audit events must include session.revoked with reason password_changed.
	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	revokedCount := 0
	for _, ev := range events {
		if ev.Event == "session.revoked" && ev.Reason == "password_changed" && ev.RevokedAt != nil && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			revokedCount++
		}
		if strings.Contains(ev.Reason, "old-password-123") || strings.Contains(ev.Reason, "new-password-456") {
			t.Fatalf("audit event leaked password: %+v", ev)
		}
	}
	if revokedCount < 2 {
		t.Fatalf("expected at least 2 session.revoked(password_changed) audit events, got %d (%+v)", revokedCount, events)
	}
}

func TestAuthChangePasswordRollsBackOnSessionRevocationFailure(t *testing.T) {
	s, h := setupAuthTestServer(t, "old-password-123")

	login := func(password, ip string) (*httptest.ResponseRecorder, *http.Cookie) {
		body := fmt.Sprintf(`{"username":"ARTEX","password":%q}`, password)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		req.RemoteAddr = ip + ":51500"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, findCookie(rec.Result().Cookies(), sessionCookieName)
	}

	recA, sessionA := login("old-password-123", "198.51.100.20")
	if recA.Code != http.StatusOK || sessionA == nil {
		t.Fatalf("login A failed: status=%d body=%s", recA.Code, recA.Body.String())
	}
	recB, sessionB := login("old-password-123", "198.51.100.21")
	if recB.Code != http.StatusOK || sessionB == nil {
		t.Fatalf("login B failed: status=%d body=%s", recB.Code, recB.Body.String())
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	fnName := "fail_change_pw_revoke_" + suffix
	trgName := "trg_fail_change_pw_revoke_" + suffix
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON auth_sessions`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)
	})

	if _, err := s.m.pg.Exec(fmt.Sprintf(`
CREATE FUNCTION %s() RETURNS trigger AS $$
BEGIN
	IF NEW.revoked_reason = 'password_changed' THEN
		RAISE EXCEPTION 'simulated session revocation outage';
	END IF;
	RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON auth_sessions
	FOR EACH ROW EXECUTE FUNCTION %s();`, fnName, trgName, fnName)); err != nil {
		t.Fatalf("install failure trigger: %v", err)
	}

	changeReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"old-password-123","new_password":"new-password-456"}`))
	changeReq.RemoteAddr = "198.51.100.20:51502"
	changeReq.Header.Set("X-Forwarded-Proto", "https")
	changeReq.AddCookie(sessionA)
	changeRec := httptest.NewRecorder()
	h.ServeHTTP(changeRec, changeReq)
	if changeRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("change-password status=%d want 503; body=%s", changeRec.Code, changeRec.Body.String())
	}
	if cleared := findCookie(changeRec.Result().Cookies(), sessionCookieName); cleared != nil {
		t.Fatalf("expected session cookie not to be cleared on rolled-back password change, got %+v", cleared)
	}

	// Remove the trigger so normal auth operations can be inspected cleanly.
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON auth_sessions`)
	_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)

	// Both existing sessions MUST still be valid (session revocation rolled back).
	for name, c := range map[string]*http.Cookie{"sessionA": sessionA, "sessionB": sessionB} {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s after rolled-back password change: status=%d want 200; body=%s", name, rec.Code, rec.Body.String())
		}
	}

	// New password MUST NOT have taken effect.
	newLoginRec, _ := login("new-password-456", "198.51.100.22")
	if newLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("login with rolled-back new password: status=%d want 401; body=%s", newLoginRec.Code, newLoginRec.Body.String())
	}

	// Old password MUST still work.
	oldLoginRec, _ := login("old-password-123", "198.51.100.23")
	if oldLoginRec.Code != http.StatusOK {
		t.Fatalf("login with original password after rollback: status=%d want 200; body=%s", oldLoginRec.Code, oldLoginRec.Body.String())
	}
}

func TestAuthLoginRateLimitingEmits429AndAuditEvent(t *testing.T) {
	s, h := setupAuthTestServer(t, "real-password-999")

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"wrong-password"}`))
		req.RemoteAddr = "198.51.100.10:52000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d want 401", i+1, rec.Code)
		}
	}

	// 4th attempt from the same IP must be rate-limited with 429.
	limitedReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"real-password-999"}`))
	limitedReq.RemoteAddr = "198.51.100.10:52001"
	limitedRec := httptest.NewRecorder()
	h.ServeHTTP(limitedRec, limitedReq)
	if limitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited login status=%d want 429; body=%s", limitedRec.Code, limitedRec.Body.String())
	}
	if limitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// A different IP is not blocked.
	otherIPReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"real-password-999"}`))
	otherIPReq.RemoteAddr = "198.51.100.99:52002"
	otherIPRec := httptest.NewRecorder()
	h.ServeHTTP(otherIPRec, otherIPReq)
	if otherIPRec.Code != http.StatusOK {
		t.Fatalf("other IP login status=%d want 200; body=%s", otherIPRec.Code, otherIPRec.Body.String())
	}

	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRateLimit := false
	for _, ev := range events {
		if ev.Event == "auth.login.rate_limited" && ev.Reason == "rate_limit_exceeded" && ev.SourceIP == "198.51.100.10" {
			foundRateLimit = true
		}
	}
	if !foundRateLimit {
		t.Fatalf("expected auth.login.rate_limited audit event, got %+v", events)
	}
}

func TestRequireAuthFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "some-opaque-session"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("requireAuth status=%d want 503 on DB outage; body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthAuditSyntheticReferenceSchema(t *testing.T) {
	revokedAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ev := db.AuthAuditEvent{
		Event:     "session.revoked",
		Actor:     "reviewer.alice@example.invalid",
		Subject:   "reviewer.alice@example.invalid",
		SessionID: "syn-jti-001",
		Reason:    "password_changed",
		RevokedAt: &revokedAt,
		SourceIP:  "198.51.100.10",
		Transport: "cookie_httponly_secure",
	}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for k, want := range map[string]string{
		"event":      "session.revoked",
		"actor":      "reviewer.alice@example.invalid",
		"subject":    "reviewer.alice@example.invalid",
		"session_id": "syn-jti-001",
		"reason":     "password_changed",
		"source_ip":  "198.51.100.10",
		"transport":  "cookie_httponly_secure",
	} {
		if got[k] != want {
			t.Fatalf("field %q = %v, want %q", k, got[k], want)
		}
	}
	if _, ok := got["revoked_at"].(string); !ok {
		t.Fatalf("missing revoked_at in serialized audit event: %s", string(data))
	}
}
