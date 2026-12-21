package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	defaultAuthRole   = db.RoleAdmin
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

// authSessionStore abstracts in-memory session and audit persistence for
// DB-less unit tests (such as filesystem-only workspace tests or router-only
// RBAC tests) while production always uses PostgreSQL (*db.DB).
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

func validateUsername(username string) string {
	u := strings.TrimSpace(username)
	if u == "" {
		return "用户名不能为空"
	}
	if utf8.RuneCountInString(u) < 2 || utf8.RuneCountInString(u) > 64 {
		return "用户名长度需在 2 到 64 个字符之间"
	}
	if strings.EqualFold(u, "ARTEX") {
		return "不能使用已废弃的共享用户名 ARTEX，请使用个人用户名"
	}
	if strings.ContainsAny(u, " \t\r\n") {
		return "用户名不能包含空白字符"
	}
	return ""
}

func validateEmail(email string) string {
	e := strings.TrimSpace(email)
	if e == "" {
		return "邮箱不能为空"
	}
	at := strings.IndexByte(e, '@')
	if at <= 0 || at == len(e)-1 || strings.ContainsAny(e, " \t\r\n") || !strings.Contains(e[at+1:], ".") {
		return "请输入有效的邮箱地址"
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

func generateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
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

// extractToken reads the opaque session token from the artex_token HttpOnly
// cookie or Authorization: Bearer header. Query-string credentials (?token=)
// are intentionally never accepted to prevent credential leakage in URLs/logs.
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

// recordAuthAudit writes a structured JSON audit record to server logs and
// persists it to auth_audit_events (or the injected test store). Raw session
// tokens, passwords, and password hashes are never included.
func (s *Server) recordAuthAudit(ev db.AuthAuditEvent) {
	payload := map[string]any{
		"event":      ev.Event,
		"actor":      ev.Actor,
		"subject":    ev.Subject,
		"session_id": ev.SessionID,
		"reason":     ev.Reason,
		"source_ip":  ev.SourceIP,
		"transport":  ev.Transport,
	}
	if ev.RevokedAt != nil {
		payload["revoked_at"] = ev.RevokedAt.UTC().Format(time.RFC3339)
	}
	if b, err := json.Marshal(payload); err == nil {
		log.Printf("[auth_audit] %s", string(b))
	}
	if s.authStore != nil {
		if _, err := s.authStore.RecordAuthAuditEvent(ev); err != nil {
			log.Printf("[auth_audit] persist failed (%s): %v", ev.Event, err)
		}
		return
	}
	if s.m != nil && s.m.pg != nil {
		if _, err := s.m.pg.RecordAuthAuditEvent(ev); err != nil {
			log.Printf("[auth_audit] persist failed (%s): %v", ev.Event, err)
		}
	}
}

func actorFromAuthSession(sess *db.AuthSession) Actor {
	sub := strings.TrimSpace(sess.Subject)
	role := strings.TrimSpace(sess.Role)
	if role == "" {
		role = db.RoleAdmin
	}
	return Actor{
		ID:          sub,
		Username:    sub,
		Email:       sub,
		DisplayName: sub,
		Role:        role,
		SessionID:   sess.SessionID,
	}
}

// lookupActorByToken validates an opaque session token against PostgreSQL
// user_sessions (or the injected in-memory store for DB-less unit tests).
// Returns (nil, nil) if the token is unknown, expired, revoked, or belongs to
// a disabled user; returns a non-nil error if the backing store is unavailable.
func (s *Server) lookupActorByToken(rawToken string) (*Actor, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, nil
	}
	tokenHash := hashSessionToken(rawToken)
	if s.authStore != nil {
		sess, err := s.authStore.ValidateAuthSession(tokenHash)
		if err != nil {
			return nil, err
		}
		if sess == nil {
			return nil, nil
		}
		actor := actorFromAuthSession(sess)
		return &actor, nil
	}
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("session store unavailable")
	}
	sess, user, err := s.m.pg.ValidateUserSessionByTokenHash(tokenHash)
	if err != nil {
		return nil, err
	}
	if sess == nil || user == nil || !user.IsActive {
		return nil, nil
	}
	return &Actor{
		ID:          user.ID,
		Username:    user.Username,
		Email:       user.Email,
		DisplayName: user.DisplayName,
		Role:        user.Role,
		SessionID:   sess.ID,
	}, nil
}

// verifyAdminActor enforces that r carries an authenticated administrator
// identity. When requireAuth has attached a live Actor to the request context,
// its role must explicitly be "admin". For direct handler calls outside
// requireAuth, the opaque bearer/cookie session token is validated against
// PostgreSQL (or the injected test store) and checked for an active admin user.
func (s *Server) verifyAdminActor(r *http.Request) (*Actor, bool) {
	if r == nil {
		return nil, false
	}
	if actor, ok := actorFromContext(r.Context()); ok {
		if strings.TrimSpace(actor.ID) == "" || !strings.EqualFold(strings.TrimSpace(actor.Role), db.RoleAdmin) {
			return nil, false
		}
		return &actor, true
	}
	tok, _, _ := s.extractToken(r)
	if tok == "" {
		return nil, false
	}
	actor, err := s.lookupActorByToken(tok)
	if err != nil || actor == nil {
		return nil, false
	}
	if strings.TrimSpace(actor.ID) == "" || !strings.EqualFold(strings.TrimSpace(actor.Role), db.RoleAdmin) {
		return nil, false
	}
	return actor, true
}

// requireAuth wraps rr with opaque PostgreSQL session validation, actor
// context propagation, and deny-by-default RBAC enforcement.
func (s *Server) requireAuth(rr *rbacRouter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := rr.mux.Handler(r)
		if rr.IsPublic(pattern) {
			rr.mux.ServeHTTP(w, r)
			return
		}

		tok, _, fromCookie := s.extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}

		actor, err := s.lookupActorByToken(tok)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if actor == nil {
			if fromCookie {
				s.clearSessionCookie(w, r)
			}
			writeErr(w, 401, "会话无效或已过期")
			return
		}

		// Deny by default: any matched protected /api/ route MUST declare an explicit role policy.
		if pattern != "" {
			allowed, ok := rr.routePolicies[pattern]
			if !ok || len(allowed) == 0 {
				writeErr(w, 403, "路由未配置访问权限策略")
				return
			}
			if !allowed[actor.Role] {
				writeErr(w, 403, "权限不足")
				return
			}
		}

		rr.mux.ServeHTTP(w, r.WithContext(withActor(r.Context(), *actor)))
	})
}

func userAuditSubject(user *db.User) string {
	if user == nil {
		return ""
	}
	if user.Email != "" {
		return user.Email
	}
	if user.Username != "" {
		return user.Username
	}
	return user.ID
}

// issueUserSession creates a new opaque PostgreSQL session row in user_sessions
// (storing only the SHA-256 hash of the random token), sets the HttpOnly cookie,
// and emits a structured session.created audit event.
func (s *Server) issueUserSession(w http.ResponseWriter, r *http.Request, pg *db.DB, user *db.User, reason string) (*db.UserSession, error) {
	if pg == nil || user == nil || user.ID == "" {
		return nil, fmt.Errorf("invalid session context")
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
	expiresAt := time.Now().UTC().Add(sessionTTL)
	sess, err := pg.CreateUserSessionWithTokenHash(sessionID, user.ID, hashSessionToken(rawToken), expiresAt, r.UserAgent(), ip)
	if err != nil {
		return nil, err
	}
	s.setSessionCookie(w, r, rawToken)
	sub := userAuditSubject(user)
	s.recordAuthAudit(db.AuthAuditEvent{
		Event:     "session.created",
		Actor:     sub,
		Subject:   sub,
		SessionID: sess.ID,
		Reason:    reason,
		SourceIP:  ip,
		Transport: s.cookieTransport(r),
	})
	return sess, nil
}

func (s *Server) recordAudit(r *http.Request, action, resourceType, resourceID string, detail any) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		return
	}
	if err := s.m.pg.RecordGovernanceAudit(actor.ID, actor.Email, actor.Role, action, resourceType, resourceID, detail); err != nil {
		log.Printf("[audit] record %s %s/%s: %v", action, resourceType, resourceID, err)
	}
}

// GET /api/auth/status — reports whether multi-user auth is initialised and
// whether a legacy settings.auth.password_hash requires migration.
// 读失败必须回 503 而不是 initialized:false：避免数据库故障时将用户导向覆盖密码。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	initialized, needsMigration, err := pg.AuthInitState()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{
		"initialized":     initialized,
		"needs_migration": needsMigration,
	})
}

// POST /api/auth/init — creates the initial named administrator account on a
// fresh installation. Rejected if any user already exists or if a legacy
// auth.password_hash awaits migration.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	initialized, needsMigration, err := pg.AuthInitState()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if initialized {
		writeErr(w, 403, "系统已完成初始化")
		return
	}
	if needsMigration {
		writeErr(w, 403, db.ErrLegacyMigrationReq.Error())
		return
	}

	var req struct {
		Username    string `json:"username"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if msg := validateUsername(req.Username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validateEmail(req.Email); msg != "" {
		writeErr(w, 400, msg)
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
	user, err := pg.BootstrapInitialAdmin("", strings.TrimSpace(req.Username), strings.TrimSpace(req.Email), strings.TrimSpace(req.DisplayName), string(hash))
	if err != nil {
		switch {
		case errors.Is(err, db.ErrAlreadyInitialized), errors.Is(err, db.ErrLegacyMigrationReq):
			writeErr(w, 403, err.Error())
		case errors.Is(err, db.ErrUserConflict):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, "保存失败: "+err.Error())
		}
		return
	}
	if _, err := s.issueUserSession(w, r, pg, user, "initial_setup"); err != nil {
		writeErr(w, 500, "会话创建失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "user": user})
}

// POST /api/auth/migrate — one-time migration converting a legacy
// settings.auth.password_hash installation into a named administrator account
// without overwriting existing credentials (unless new_password is supplied).
func (s *Server) authMigrate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	initialized, needsMigration, err := pg.AuthInitState()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if initialized {
		writeErr(w, 403, "系统已完成初始化")
		return
	}
	if !needsMigration {
		writeErr(w, 400, db.ErrMigrationNotNeeded.Error())
		return
	}

	var req struct {
		Username        string `json:"username"`
		Email           string `json:"email"`
		DisplayName     string `json:"display_name"`
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if msg := validateUsername(req.Username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validateEmail(req.Email); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if req.CurrentPassword == "" {
		writeErr(w, 400, "请输入旧版管理员密码以验证身份")
		return
	}
	var newHash string
	if req.NewPassword != "" {
		if msg := validatePassword(req.NewPassword); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "密码加密失败")
			return
		}
		newHash = string(h)
	}

	user, err := pg.MigrateLegacyAdmin(
		"",
		strings.TrimSpace(req.Username),
		strings.TrimSpace(req.Email),
		strings.TrimSpace(req.DisplayName),
		req.CurrentPassword,
		newHash,
	)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidCredentials):
			writeErr(w, 401, "旧版管理员密码错误")
		case errors.Is(err, db.ErrAlreadyInitialized):
			writeErr(w, 403, err.Error())
		case errors.Is(err, db.ErrMigrationNotNeeded):
			writeErr(w, 400, err.Error())
		case errors.Is(err, db.ErrUserConflict):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, "迁移失败: "+err.Error())
		}
		return
	}

	if _, err := s.issueUserSession(w, r, pg, user, "legacy_migration"); err != nil {
		writeErr(w, 500, "会话创建失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "user": user})
}

// POST /api/auth/login — validates per-user username/email and password with
// per-IP sliding-window failed-login rate limiting, issues an HttpOnly opaque
// PostgreSQL session cookie, and returns the authoritative user profile.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ip := s.clientIP(r)
	limiter := s.getLoginLimiter()
	now := time.Now()
	if allowed, retryAfter := limiter.allow(ip, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.rate_limited",
			Actor:     ip,
			Reason:    "rate_limit_exceeded",
			SourceIP:  ip,
			Transport: s.cookieTransport(r),
		})
		writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后再试")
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
	initialized, needsMigration, err := pg.AuthInitState()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !initialized {
		if needsMigration {
			writeErr(w, 403, db.ErrLegacyMigrationReq.Error())
			return
		}
		writeErr(w, 403, "系统尚未初始化，请先创建管理员账户")
		return
	}

	identifier := strings.TrimSpace(req.Username)
	if identifier == "" || req.Password == "" || strings.EqualFold(identifier, "ARTEX") {
		limiter.recordFailure(ip, time.Now())
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     identifier,
			Subject:   identifier,
			Reason:    "invalid_credentials",
			SourceIP:  ip,
			Transport: s.cookieTransport(r),
		})
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	user, err := pg.GetUserByLogin(identifier)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if user == nil || !user.IsActive {
		limiter.recordFailure(ip, time.Now())
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     identifier,
			Subject:   identifier,
			Reason:    "invalid_credentials",
			SourceIP:  ip,
			Transport: s.cookieTransport(r),
		})
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		limiter.recordFailure(ip, time.Now())
		sub := userAuditSubject(user)
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.login.failed",
			Actor:     sub,
			Subject:   sub,
			Reason:    "invalid_credentials",
			SourceIP:  ip,
			Transport: s.cookieTransport(r),
		})
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	limiter.reset(ip)
	if _, err := s.issueUserSession(w, r, pg, user, "password_login"); err != nil {
		writeErr(w, 500, "会话创建失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "user": user})
}

// GET /api/auth/me — returns the authoritative authenticated user profile.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	if s.m != nil && s.m.pg != nil {
		user, err := s.m.pg.GetUserByID(actor.ID)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if user == nil || !user.IsActive {
			s.clearSessionCookie(w, r)
			writeErr(w, 401, "账户已停用或不存在")
			return
		}
		writeJSON(w, 200, map[string]any{
			"authenticated": true,
			"user":          user,
			"session_id":    actor.SessionID,
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"authenticated": true,
		"session_id":    actor.SessionID,
		"user": map[string]any{
			"id":           actor.ID,
			"username":     actor.Username,
			"email":        actor.Email,
			"display_name": actor.DisplayName,
			"role":         actor.Role,
			"is_active":    true,
		},
	})
}

// POST /api/auth/logout — revokes the caller's current session immediately in
// PostgreSQL, records a session.revoked audit event, and clears the HttpOnly
// cookie only after server-side revocation succeeds.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	tok, transport, _ := s.extractToken(r)
	if s.authStore != nil {
		if tok != "" {
			revoked, err := s.authStore.RevokeAuthSessionByHash(hashSessionToken(tok), "user_logout")
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if revoked != nil {
				s.recordAuthAudit(db.AuthAuditEvent{
					Event:     "session.revoked",
					Actor:     actor.Label(),
					Subject:   actor.Label(),
					SessionID: revoked.SessionID,
					Reason:    "user_logout",
					RevokedAt: revoked.RevokedAt,
					SourceIP:  s.clientIP(r),
					Transport: transport,
				})
			}
		}
	} else if s.m != nil && s.m.pg != nil {
		var revoked *db.UserSession
		var err error
		if tok != "" {
			revoked, err = s.m.pg.RevokeUserSessionByTokenHash(hashSessionToken(tok), "user_logout")
		} else if actor.SessionID != "" {
			err = s.m.pg.RevokeSession(actor.SessionID)
		}
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		now := time.Now().UTC()
		revokedAt := &now
		sessionID := actor.SessionID
		if revoked != nil {
			sessionID = revoked.ID
			if revoked.RevokedAt != nil {
				revokedAt = revoked.RevokedAt
			}
		}
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "session.revoked",
			Actor:     actor.Label(),
			Subject:   actor.Label(),
			SessionID: sessionID,
			Reason:    "user_logout",
			RevokedAt: revokedAt,
			SourceIP:  s.clientIP(r),
			Transport: transport,
		})
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the authenticated user's own
// password, atomically revokes all active sessions for that user, clears the
// cookie, and emits structured session.revoked audit events.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	_, transport, _ := s.extractToken(r)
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
	user, err := pg.GetUserByID(actor.ID)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if user == nil || !user.IsActive {
		writeErr(w, 401, "账户已停用或不存在")
		return
	}
	ip := s.clientIP(r)
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "auth.password_change.failed",
			Actor:     actor.Label(),
			Subject:   actor.Label(),
			SessionID: actor.SessionID,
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
	revokedSessions, err := pg.ChangeUserPasswordAuditedReturningSessions(user.ID, string(newHash), "password_changed", db.GovernanceAuditLogInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    actor.Role,
		Action:       "user.change_password",
		ResourceType: "user",
		ResourceID:   user.ID,
		Detail:       map[string]any{"username": user.Username},
	})
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if len(revokedSessions) == 0 {
		now := time.Now().UTC()
		s.recordAuthAudit(db.AuthAuditEvent{
			Event:     "session.revoked",
			Actor:     actor.Label(),
			Subject:   actor.Label(),
			SessionID: actor.SessionID,
			Reason:    "password_changed",
			RevokedAt: &now,
			SourceIP:  ip,
			Transport: transport,
		})
	} else {
		for _, rs := range revokedSessions {
			s.recordAuthAudit(db.AuthAuditEvent{
				Event:     "session.revoked",
				Actor:     actor.Label(),
				Subject:   actor.Label(),
				SessionID: rs.ID,
				Reason:    "password_changed",
				RevokedAt: rs.RevokedAt,
				SourceIP:  ip,
				Transport: transport,
			})
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}
