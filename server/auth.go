package server

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename    = "jwt.key"
	minJWTKeyLen      = 32
	authPassKey       = "auth.password_hash"
	sessionCookieName = "artex_token"
	jwtTTL            = 7 * 24 * time.Hour
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// authClaims is the JWT payload issued for an individual user session.
type authClaims struct {
	Username     string `json:"username"`
	Email        string `json:"email"`
	Role         string `json:"role"`
	TokenVersion int64  `json:"ver"`
	jwt.RegisteredClaims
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

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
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
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

// signJWT issues a 7-day HS256 token bound to a specific user and session.
func signJWT(key []byte, user *db.User, sessionID string) (string, error) {
	if user == nil || user.ID == "" || sessionID == "" {
		return "", fmt.Errorf("invalid user or session for jwt")
	}
	now := time.Now()
	claims := authClaims{
		Username:     user.Username,
		Email:        user.Email,
		Role:         user.Role,
		TokenVersion: user.TokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID,
			Subject:   user.ID,
			ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

// verifyJWT parses and validates an HS256 token and returns its claims.
// Legacy shared "ARTEX" tokens or tokens missing session/user claims are rejected.
func verifyJWT(tokenStr string, key []byte) (*authClaims, error) {
	claims := &authClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	if claims.Subject == "" || strings.EqualFold(claims.Subject, "ARTEX") {
		return nil, fmt.Errorf("legacy or empty subject")
	}
	if claims.ID == "" || claims.TokenVersion <= 0 || !db.ValidRole(claims.Role) {
		return nil, fmt.Errorf("incomplete session claims")
	}
	return claims, nil
}

func isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		first := strings.TrimSpace(strings.Split(proto, ",")[0])
		if strings.EqualFold(first, "https") {
			return true
		}
	}
	return false
}

// verifyAdminJWT validates tokenStr as an HS256 session JWT and requires both a
// non-empty non-legacy subject and an explicit "admin" role claim. Tokens with
// missing or non-admin roles fail closed so privileged opt-outs cannot bypass
// role checks.
func verifyAdminJWT(tokenStr string, key []byte) (*authClaims, bool) {
	if strings.TrimSpace(tokenStr) == "" || len(key) == 0 {
		return nil, false
	}
	claims, err := verifyJWT(tokenStr, key)
	if err != nil {
		return nil, false
	}
	if strings.TrimSpace(claims.Subject) == "" || !strings.EqualFold(strings.TrimSpace(claims.Role), db.RoleAdmin) {
		return nil, false
	}
	return claims, true
}

// verifyAdminActor enforces that r carries an authenticated administrator
// identity. When requireAuth has attached a live Actor to the request context,
// its role must explicitly be "admin". For direct handler calls outside
// requireAuth, the bearer/cookie JWT is validated via verifyAdminJWT and, when
// backed by PostgreSQL, checked against live user and session state.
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
	claims, ok := verifyAdminJWT(extractToken(r), s.jwtKey)
	if !ok {
		return nil, false
	}
	if s != nil && s.m != nil && s.m.pg != nil && !s.allowStatelessTestAuth {
		user, err := s.m.pg.GetUserByID(claims.Subject)
		if err != nil || user == nil || !user.IsActive || user.TokenVersion != claims.TokenVersion {
			return nil, false
		}
		if !strings.EqualFold(strings.TrimSpace(user.Role), db.RoleAdmin) {
			return nil, false
		}
		sess, err := s.m.pg.GetActiveSession(claims.ID, user.ID)
		if err != nil || sess == nil || sess.UserID != user.ID {
			return nil, false
		}
		return &Actor{
			ID:          user.ID,
			Username:    user.Username,
			Email:       user.Email,
			DisplayName: user.DisplayName,
			Role:        user.Role,
			SessionID:   sess.ID,
		}, true
	}
	return &Actor{
		ID:        claims.Subject,
		Username:  claims.Username,
		Email:     claims.Email,
		Role:      claims.Role,
		SessionID: claims.ID,
	}, true
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
}

// extractTokenWithSource reads the session token from the artex_token HttpOnly
// cookie or Authorization: Bearer header. Query-string credentials (?token=)
// are intentionally never accepted to prevent credential leakage in URLs/logs.
func extractTokenWithSource(r *http.Request) (token string, fromCookie bool) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")); tok != "" {
			return tok, false
		}
	}
	return "", false
}

// extractToken reads the session token from the artex_token HttpOnly cookie
// or Authorization: Bearer header.
func extractToken(r *http.Request) string {
	tok, _ := extractTokenWithSource(r)
	return tok
}

// requireAuth wraps rr with JWT verification, live PostgreSQL user/session checks,
// actor context propagation, and deny-by-default RBAC enforcement.
func (s *Server) requireAuth(rr *rbacRouter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := rr.mux.Handler(r)
		if rr.IsPublic(pattern) {
			rr.mux.ServeHTTP(w, r)
			return
		}

		tok, fromCookie := extractTokenWithSource(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		claims, err := verifyJWT(tok, s.jwtKey)
		if err != nil {
			if fromCookie {
				clearSessionCookie(w, r)
			}
			writeErr(w, 401, "token 无效或已过期")
			return
		}

		var actor Actor
		if s.m != nil && s.m.pg != nil {
			user, err := s.m.pg.GetUserByID(claims.Subject)
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if user == nil || !user.IsActive || user.TokenVersion != claims.TokenVersion {
				if fromCookie {
					clearSessionCookie(w, r)
				}
				writeErr(w, 401, "账户已停用或凭证已失效")
				return
			}
			sess, err := s.m.pg.GetActiveSession(claims.ID, user.ID)
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if sess == nil {
				if fromCookie {
					clearSessionCookie(w, r)
				}
				writeErr(w, 401, "会话已失效，请重新登录")
				return
			}
			actor = Actor{
				ID:          user.ID,
				Username:    user.Username,
				Email:       user.Email,
				DisplayName: user.DisplayName,
				Role:        user.Role,
				SessionID:   sess.ID,
			}
		} else if s.allowStatelessTestAuth {
			actor = Actor{
				ID:          claims.Subject,
				Username:    claims.Username,
				Email:       claims.Email,
				DisplayName: claims.Username,
				Role:        claims.Role,
				SessionID:   claims.ID,
			}
		} else {
			writeErr(w, 503, errDataSourceUnavailable)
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

		rr.mux.ServeHTTP(w, r.WithContext(withActor(r.Context(), actor)))
	})
}

func (s *Server) issueSessionToken(pg *db.DB, user *db.User, r *http.Request) (string, error) {
	sessionID := "ses-" + uuid.NewString()
	expiresAt := time.Now().UTC().Add(jwtTTL)
	if _, err := pg.CreateUserSession(sessionID, user.ID, expiresAt, r.UserAgent(), r.RemoteAddr); err != nil {
		return "", err
	}
	return signJWT(s.jwtKey, user, sessionID)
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
	tok, err := s.issueSessionToken(pg, user, r)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	setSessionCookie(w, r, tok)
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

	tok, err := s.issueSessionToken(pg, user, r)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "user": user})
}

// POST /api/auth/login — validates per-user username/email and password and
// returns a session-bound JWT plus the authoritative user profile.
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
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	user, err := pg.GetUserByLogin(identifier)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if user == nil || !user.IsActive {
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	tok, err := s.issueSessionToken(pg, user, r)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	_ = pg.TouchUserLogin(user.ID)
	setSessionCookie(w, r, tok)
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
			clearSessionCookie(w, r)
			writeErr(w, 401, "账户已停用或不存在")
			return
		}
		writeJSON(w, 200, map[string]any{"authenticated": true, "user": user})
		return
	}
	writeJSON(w, 200, map[string]any{
		"authenticated": true,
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

// POST /api/auth/logout — revokes the caller's current session immediately and
// clears the HttpOnly cookie only after server-side revocation succeeds.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	if s.m != nil && s.m.pg != nil && actor.SessionID != "" {
		if err := s.m.pg.RevokeSession(actor.SessionID); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}
	clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the authenticated user's own password.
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
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := pg.ChangeUserPasswordAudited(user.ID, string(newHash), db.GovernanceAuditLogInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    actor.Role,
		Action:       "user.change_password",
		ResourceType: "user",
		ResourceID:   user.ID,
		Detail:       map[string]any{"username": user.Username},
	}); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}
