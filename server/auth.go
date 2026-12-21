package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename    = "jwt.key"
	minJWTKeyLen      = 32
	authPassKey       = "auth.password_hash"
	sessionCookieName = "artex_token"
	sessionTTL        = 7 * 24 * time.Hour
	authSubject       = "ARTEX"
	defaultAuthRole   = "admin"
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72

	defaultLoginMaxFailures = 5
	defaultLoginWindow      = 5 * time.Minute

	// envTrustedProxies configures comma-separated IP addresses or CIDRs
	// (e.g. "127.0.0.1,::1,10.0.0.0/8") whose forwarded headers
	// (X-Forwarded-For, X-Real-IP, X-Forwarded-Proto) are trusted.
	// When unset/empty, ARTEX assumes direct connections and ignores forwarded headers.
	envTrustedProxies = "ARTEX_TRUSTED_PROXIES"
)

// errDataSourceUnavailable 是密码/会话相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"或放行认证：authInit 曾因此在数据库报错时放行，让未认证请求
// 覆盖掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// authSessionStore abstracts PostgreSQL session and audit persistence so
// non-database unit tests (such as filesystem-only workspace tests) can supply
// an in-memory session store while production always uses *db.DB.
type authSessionStore interface {
	CreateAuthSession(sessionID, tokenHash, subject, sourceIP string, expiresAt time.Time) (*db.AuthSession, error)
	CreateAuthSessionWithRole(sessionID, tokenHash, subject, role, sourceIP string, expiresAt time.Time) (*db.AuthSession, error)
	ValidateAuthSession(tokenHash string) (*db.AuthSession, error)
	RevokeAuthSessionByHash(tokenHash, reason string) (*db.AuthSession, error)
	RevokeAllAuthSessions(reason string) ([]db.AuthSession, error)
	RecordAuthAuditEvent(ev db.AuthAuditEvent) (*db.AuthAuditEvent, error)
}

// loginRateLimiter enforces per-IP failed-login throttling using a sliding window.
type loginRateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	attempts    map[string][]time.Time
}

func newLoginRateLimiter(maxFailures int, window time.Duration) *loginRateLimiter {
	if maxFailures <= 0 {
		maxFailures = defaultLoginMaxFailures
	}
	if window <= 0 {
		window = defaultLoginWindow
	}
	return &loginRateLimiter{
		maxFailures: maxFailures,
		window:      window,
		attempts:    make(map[string][]time.Time),
	}
}

func (l *loginRateLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	list := l.attempts[ip]
	keep := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) == 0 {
		delete(l.attempts, ip)
		return nil
	}
	l.attempts[ip] = keep
	return keep
}

func (l *loginRateLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.pruneLocked(ip, now)
	if len(list) < l.maxFailures {
		return true, 0
	}
	retryAfter := list[0].Add(l.window).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *loginRateLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.pruneLocked(ip, now)
	l.attempts[ip] = append(list, now)
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

func (s *Server) getLoginLimiter() *loginRateLimiter {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.loginLimiter == nil {
		s.loginLimiter = newLoginRateLimiter(defaultLoginMaxFailures, defaultLoginWindow)
	}
	return s.loginLimiter
}

func (s *Server) sessionStore() authSessionStore {
	if s.authStore != nil {
		return s.authStore
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte key from keyDir/jwt.key (migrating any
// legacy file out of the browsable dataDir). Retained for backward-compatible
// key directory hygiene on existing deployments.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if _, serr := os.Stat(legacy); serr == nil {
				data, rerr := os.ReadFile(legacy)
				if rerr != nil {
					return nil, fmt.Errorf("read legacy jwt key %s: %w (if upgrading to non-root UID 10001, run scripts/migrate-data-uid.sh first)", legacy, rerr)
				}
				trimmed := strings.TrimSpace(string(data))
				if len(trimmed) < minJWTKeyLen {
					return nil, fmt.Errorf("invalid legacy jwt key %s: expected at least %d bytes, got %d (original file preserved)", legacy, minJWTKeyLen, len(trimmed))
				}
				if werr := os.WriteFile(path, data, 0o600); werr != nil {
					return nil, fmt.Errorf("migrate legacy jwt key to %s: %w", path, werr)
				}
				_ = os.Remove(legacy)
				log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				return []byte(trimmed), nil
			} else if !os.IsNotExist(serr) {
				return nil, fmt.Errorf("stat legacy jwt key %s: %w", legacy, serr)
			}
		} else if err != nil {
			return nil, fmt.Errorf("stat jwt key %s: %w", path, err)
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		trimmed := strings.TrimSpace(string(data))
		if len(trimmed) < minJWTKeyLen {
			return nil, fmt.Errorf("invalid jwt key %s: expected at least %d bytes, got %d (existing file preserved)", path, minJWTKeyLen, len(trimmed))
		}
		return []byte(trimmed), nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key %s: %w", path, err)
	}
	buf := make([]byte, minJWTKeyLen)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

// authActor represents the authenticated principal derived from a validated
// PostgreSQL session.
type authActor struct {
	Actor string
	Role  string
}

type authActorCtxKey struct{}

func withAuthActor(ctx context.Context, actor authActor) context.Context {
	return context.WithValue(ctx, authActorCtxKey{}, actor)
}

func authActorFromContext(ctx context.Context) (authActor, bool) {
	if ctx == nil {
		return authActor{}, false
	}
	a, ok := ctx.Value(authActorCtxKey{}).(authActor)
	if !ok || strings.TrimSpace(a.Actor) == "" {
		return authActor{}, false
	}
	return a, true
}

func authActorFromSession(sess *db.AuthSession) authActor {
	if sess == nil {
		return authActor{Actor: authSubject, Role: defaultAuthRole}
	}
	subject := strings.TrimSpace(sess.Subject)
	if subject == "" {
		subject = authSubject
	}
	role := strings.TrimSpace(sess.Role)
	if role == "" {
		role = defaultAuthRole
	}
	return authActor{Actor: subject, Role: role}
}

func generateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

type authSubjectKey struct{}

// authSubjectFromContext returns the authenticated session subject attached by requireAuth.
func authSubjectFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if sub, ok := ctx.Value(authSubjectKey{}).(string); ok && strings.TrimSpace(sub) != "" {
		return sub
	}
	if actor, ok := authActorFromContext(ctx); ok {
		return actor.Actor
	}
	return ""
}

func generateSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "ses_" + hex.EncodeToString(buf), nil
}

func hashSessionToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func parseTrustedProxyEntry(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return netip.Prefix{}, fmt.Errorf("empty trusted proxy entry")
	}
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseTrustedProxiesCSV(raw string) ([]netip.Prefix, []string) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	var invalid []string
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		p, err := parseTrustedProxyEntry(trimmed)
		if err != nil {
			invalid = append(invalid, trimmed)
			continue
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, invalid
}

// SetTrustedProxies configures the trusted reverse-proxy IPs/CIDRs for this
// Server instance. Calling SetTrustedProxies() with no entries explicitly
// disables forwarded-header trust (direct deployment mode).
func (s *Server) SetTrustedProxies(entries ...string) error {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		for _, part := range strings.Split(entry, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			p, err := parseTrustedProxyEntry(trimmed)
			if err != nil {
				return fmt.Errorf("invalid trusted proxy %q: %w", trimmed, err)
			}
			prefixes = append(prefixes, p)
		}
	}
	s.authMu.Lock()
	s.trustedProxies = prefixes
	s.trustedProxiesInit = true
	s.authMu.Unlock()
	return nil
}

func (s *Server) trustedProxyPrefixes() []netip.Prefix {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if !s.trustedProxiesInit {
		prefixes, invalid := parseTrustedProxiesCSV(os.Getenv(envTrustedProxies))
		if len(invalid) > 0 {
			log.Printf("[auth] ignoring invalid %s entries: %v", envTrustedProxies, invalid)
		}
		s.trustedProxies = prefixes
		s.trustedProxiesInit = true
	}
	return s.trustedProxies
}

func peerAddr(r *http.Request) (netip.Addr, string) {
	if r == nil {
		return netip.Addr{}, ""
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return netip.Addr{}, ""
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr, addr.String()
	}
	return netip.Addr{}, host
}

func isTrustedProxyAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) isTrustedProxyRequest(r *http.Request) bool {
	peer, _ := peerAddr(r)
	return isTrustedProxyAddr(peer, s.trustedProxyPrefixes())
}

func (s *Server) isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !s.isTrustedProxyRequest(r) {
		return false
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		first := strings.TrimSpace(strings.Split(proto, ",")[0])
		if strings.EqualFold(first, "https") {
			return true
		}
	}
	return false
}

func (s *Server) cookieTransport(r *http.Request) string {
	if s.isSecureRequest(r) {
		return "cookie_httponly_secure"
	}
	return "cookie_httponly"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isSecureRequest(r),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isSecureRequest(r),
	})
}

// clientIP resolves the caller's IP address for login rate limiting and auth
// audit logging. For direct connections (or peers outside trustedProxies), it
// always uses the TCP peer address from r.RemoteAddr and ignores forwarded
// headers. Only when the peer matches a configured trusted proxy does it read
// X-Forwarded-For (selecting the rightmost untrusted IP to resist client-side
// header spoofing) or X-Real-IP.
func (s *Server) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peer, peerStr := peerAddr(r)
	trusted := s.trustedProxyPrefixes()
	if !isTrustedProxyAddr(peer, trusted) {
		return peerStr
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		var lastValid string
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if candidate == "" {
				continue
			}
			addr, err := netip.ParseAddr(candidate)
			if err != nil {
				break
			}
			addr = addr.Unmap()
			lastValid = addr.String()
			if !isTrustedProxyAddr(addr, trusted) {
				return lastValid
			}
		}
		if lastValid != "" {
			return lastValid
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.Unmap().String()
		}
	}
	return peerStr
}

func currentUserPayload(subject string) map[string]any {
	if subject == "" {
		subject = authSubject
	}
	return map[string]any{
		"id":       "1",
		"name":     subject,
		"username": subject,
		"email":    "",
		"avatar":   "",
		"role":     "operator",
	}
}

// extractToken reads the opaque session token from the artex_token HttpOnly
// cookie or Authorization: Bearer header. Query-string credentials (?token=)
// are intentionally never accepted.
func (s *Server) extractToken(r *http.Request) (token string, transport string, fromCookie bool) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value, s.cookieTransport(r), true
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")); tok != "" {
			return tok, "authorization_bearer", false
		}
	}
	return "", "", false
}

// verifyAdminSession validates the request's PostgreSQL-backed session (from
// HttpOnly cookie or Authorization: Bearer header) and requires both a
// non-empty subject and an explicit "admin" role on the stored session row.
// Sessions with missing, empty, or non-admin roles fail closed so privileged
// opt-outs cannot bypass role checks.
func (s *Server) verifyAdminSession(r *http.Request) (authActor, bool) {
	tok, _, _ := s.extractToken(r)
	if tok == "" {
		return authActor{}, false
	}
	store := s.sessionStore()
	if store == nil {
		return authActor{}, false
	}
	sess, err := store.ValidateAuthSession(hashSessionToken(tok))
	if err != nil || sess == nil {
		return authActor{}, false
	}
	subject := strings.TrimSpace(sess.Subject)
	role := strings.TrimSpace(sess.Role)
	if subject == "" || !strings.EqualFold(role, "admin") {
		return authActor{}, false
	}
	return authActor{Actor: subject, Role: role}, true
}

// recordAuthAudit logs a structured JSON authentication audit event and
// persists it to auth_audit_events. Never pass raw session tokens, plaintext
// passwords, or password hashes in ev.
func (s *Server) recordAuthAudit(ev db.AuthAuditEvent) {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if b, err := json.Marshal(ev); err == nil {
		log.Printf("[auth.audit] %s", string(b))
	}
	if store := s.sessionStore(); store != nil {
		if _, err := store.RecordAuthAuditEvent(ev); err != nil {
			log.Printf("[auth.audit] persist failed (event=%s): %v", ev.Event, err)
		}
	}
}

func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, subject, reason string) (*db.AuthSession, error) {
	store := s.sessionStore()
	if store == nil {
		return nil, fmt.Errorf("session store unavailable")
	}
	rawToken, err := generateOpaqueToken()
	if err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}
	sessionID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("generate session id: %w", err)
	}
	ip := s.clientIP(r)
	sess, err := store.CreateAuthSession(sessionID, hashSessionToken(rawToken), subject, ip, time.Now().Add(sessionTTL))
	if err != nil {
		return nil, err
	}
	s.setSessionCookie(w, r, rawToken)
	s.recordAuthAudit(db.AuthAuditEvent{
		Event:     "session.created",
		Actor:     subject,
		Subject:   subject,
		SessionID: sess.SessionID,
		Reason:    reason,
		SourceIP:  ip,
		Transport: s.cookieTransport(r),
	})
	return sess, nil
}

// authenticateRequest validates the session token from cookie or Bearer header
// against auth_sessions. Fails closed with HTTP 503 on database errors and HTTP
// 401 on missing, expired, or revoked sessions.
func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request) (*db.AuthSession, string, bool) {
	tok, transport, fromCookie := s.extractToken(r)
	if tok == "" {
		writeErr(w, 401, "未授权")
		return nil, "", false
	}
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, "", false
	}
	sess, err := store.ValidateAuthSession(hashSessionToken(tok))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, "", false
	}
	if sess == nil {
		if fromCookie {
			s.clearSessionCookie(w, r)
		}
		writeErr(w, 401, "会话无效或已过期")
		return nil, "", false
	}
	return sess, transport, true
}

// requireAuth wraps h with PostgreSQL session validation and injects the
// authenticated actor identity into the request context for downstream
// governance and intercept audit logging.
// /api/auth/* and /api/health are exempt (authenticated /api/auth/* endpoints
// validate the session inside their handlers).
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		sess, _, ok := s.authenticateRequest(w, r)
		if !ok {
			return
		}
		actor := authActorFromSession(sess)
		ctx := withAuthActor(r.Context(), actor)
		ctx = context.WithValue(ctx, authSubjectKey{}, actor.Actor)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// GET /api/auth/me — validates the current session cookie and returns operator identity.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	sess, _, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{
		"authenticated": true,
		"user":          currentUserPayload(sess.Subject),
		"session_id":    sess.SessionID,
		"expires_at":    sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	if _, err := s.issueSession(w, r, authSubject, "initial_setup"); err != nil {
		writeErr(w, 500, "会话创建失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "user": currentUserPayload(authSubject)})
}

// POST /api/auth/logout — revokes the current session in PostgreSQL, clears the
// HttpOnly cookie, and records a session.revoked audit event.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	tok, transport, _ := s.extractToken(r)
	if tok != "" {
		revoked, err := store.RevokeAuthSessionByHash(hashSessionToken(tok), "user_logout")
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if revoked != nil {
			s.recordAuthAudit(db.AuthAuditEvent{
				Event:     "session.revoked",
				Actor:     revoked.Subject,
				Subject:   revoked.Subject,
				SessionID: revoked.SessionID,
				Reason:    "user_logout",
				RevokedAt: revoked.RevokedAt,
				SourceIP:  s.clientIP(r),
				Transport: transport,
			})
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the admin password, revokes all
// active sessions in PostgreSQL, clears the cookie, and records audit events.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	currentSess, transport, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	ip := s.clientIP(r)
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.password_change.failed",
			Actor:     currentSess.Subject,
			Subject:   currentSess.Subject,
			SessionID: currentSess.SessionID,
			Reason:    "invalid_old_password",
			SourceIP:  ip,
			Transport: transport,
		})
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	revokedSessions, err := pg.UpdatePasswordAndRevokeAllSessions(authPassKey, string(newHash), "password_changed")
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if len(revokedSessions) == 0 {
		now := time.Now().UTC()
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "session.revoked",
			Actor:     currentSess.Subject,
			Subject:   currentSess.Subject,
			SessionID: currentSess.SessionID,
			Reason:    "password_changed",
			RevokedAt: &now,
			SourceIP:  ip,
			Transport: transport,
		})
	} else {
		for _, rs := range revokedSessions {
			s.recordAuthAudit(db.AuthAuditEvent{
				Event:     "session.revoked",
				Actor:     currentSess.Subject,
				Subject:   rs.Subject,
				SessionID: rs.SessionID,
				Reason:    "password_changed",
				RevokedAt: rs.RevokedAt,
				SourceIP:  ip,
				Transport: transport,
			})
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true, "revoked_sessions": len(revokedSessions)})
}

// POST /api/auth/login — validates username/password with per-IP rate limiting,
// creates a PostgreSQL session, sets an HttpOnly cookie, and emits audit events.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	ip := s.clientIP(r)
	transport := s.cookieTransport(r)
	now := time.Now()
	limiter := s.getLoginLimiter()
	if allowed, retryAfter := limiter.allow(ip, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.rate_limited",
			Actor:     req.Username,
			Subject:   authSubject,
			Reason:    "rate_limit_exceeded",
			SourceIP:  ip,
			Transport: transport,
		})
		writeErr(w, 429, "登录尝试过于频繁，请稍后重试")
		return
	}
	if req.Username != authSubject {
		limiter.recordFailure(ip, now)
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     req.Username,
			Subject:   authSubject,
			Reason:    "invalid_credentials",
			SourceIP:  ip,
			Transport: transport,
		})
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     req.Username,
			Subject:   authSubject,
			Reason:    "password_not_initialized",
			SourceIP:  ip,
			Transport: transport,
		})
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		limiter.recordFailure(ip, now)
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     req.Username,
			Subject:   authSubject,
			Reason:    "invalid_credentials",
			SourceIP:  ip,
			Transport: transport,
		})
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	limiter.reset(ip)
	if _, err := s.issueSession(w, r, authSubject, "login"); err != nil {
		writeErr(w, 500, "会话创建失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "user": currentUserPayload(authSubject)})
}
