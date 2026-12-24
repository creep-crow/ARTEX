package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redact"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

const (
	RoleReviewer = "reviewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"

	legacyAuthPassKey     = "auth.password_hash"
	authInitAdvisoryLock  = int64(42190811) // serializes initial setup & legacy migration
	lastAdminAdvisoryLock = int64(42190812) // serializes admin role demotion/deactivation/deletion
)

var (
	ErrUserNotFound       = errors.New("用户不存在")
	ErrUserConflict       = errors.New("用户名或邮箱已存在")
	ErrLastAdmin          = errors.New("不能删除、停用或降级最后一个启用的管理员账户")
	ErrAlreadyInitialized = errors.New("系统已完成初始化")
	ErrLegacyMigrationReq = errors.New("实例存在旧版共享密码，请先完成管理员账户迁移")
	ErrMigrationNotNeeded = errors.New("当前实例无需旧版密码迁移")
	ErrInvalidCredentials = errors.New("用户名或密码错误")
)

// ValidRole returns true when role is one of the built-in RBAC roles.
func ValidRole(role string) bool {
	switch role {
	case RoleReviewer, RoleOperator, RoleAdmin:
		return true
	default:
		return false
	}
}

// User represents a row in the users table.
type User struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	DisplayName  string     `json:"display_name"`
	Role         string     `json:"role"`
	PasswordHash string     `json:"-"`
	IsActive     bool       `json:"is_active"`
	TokenVersion int64      `json:"token_version"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// UserSession represents a row in the user_sessions table.
type UserSession struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
	ExpiresAt     time.Time  `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	UserAgent     string     `json:"user_agent"`
	IPAddress     string     `json:"ip_address"`
}

// GovernanceAuditLog represents a row in governance_audit_logs.
type GovernanceAuditLog struct {
	ID           int64           `json:"id"`
	ActorID      string          `json:"actor_id"`
	ActorEmail   string          `json:"actor_email"`
	ActorRole    string          `json:"actor_role"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Detail       json.RawMessage `json:"detail"`
	CreatedAt    time.Time       `json:"created_at"`
}

// GovernanceAuditLogInput carries verified actor attribution and event metadata
// written atomically inside the same SQL transaction as user management mutations.
type GovernanceAuditLogInput struct {
	ActorID      string
	ActorEmail   string
	ActorRole    string
	Action       string
	ResourceType string
	ResourceID   string
	Detail       any
}

// SetGovernanceAuditLogWriteHook installs a test-only hook invoked inside
// recordGovernanceAuditTx. Pass nil to clear.
func (d *DB) SetGovernanceAuditLogWriteHook(fn func(tx *sql.Tx, entry GovernanceAuditLogInput) error) {
	d.governanceAuditLogWriteHook = fn
}

const userCols = `id, username, email, display_name, role, password_hash, is_active, token_version, created_at, updated_at, disabled_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	err := row.Scan(
		&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role,
		&u.PasswordHash, &u.IsActive, &u.TokenVersion,
		&u.CreatedAt, &u.UpdatedAt, &u.DisabledAt, &u.LastLoginAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func newUserID() string {
	return "usr-" + uuid.NewString()
}

// AuthInitState reports whether multi-user auth has been initialized and whether
// a legacy settings.auth.password_hash exists awaiting migration.
func (d *DB) AuthInitState() (initialized bool, needsMigration bool, err error) {
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, false, err
	}
	if count > 0 {
		return true, false, nil
	}
	hash, ok, err := d.GetSetting(legacyAuthPassKey)
	if err != nil {
		return false, false, err
	}
	if ok && strings.TrimSpace(hash) != "" {
		return false, true, nil
	}
	return false, false, nil
}

// BootstrapInitialAdmin atomically creates the first named admin account on a
// fresh installation. It fails closed with ErrAlreadyInitialized if any user
// exists, or ErrLegacyMigrationReq if a legacy auth.password_hash is present.
func (d *DB) BootstrapInitialAdmin(id, username, email, displayName, passwordHash string) (*User, error) {
	if id == "" {
		id = newUserID()
	}
	if displayName == "" {
		displayName = username
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, authInitAdvisoryLock); err != nil {
		return nil, err
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, ErrAlreadyInitialized
	}
	var legacyHash string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, legacyAuthPassKey).Scan(&legacyHash)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if err == nil && strings.TrimSpace(legacyHash) != "" {
		return nil, ErrLegacyMigrationReq
	}
	u, err := scanUser(tx.QueryRow(`
INSERT INTO users(id, username, email, display_name, role, password_hash, is_active, token_version)
VALUES ($1, $2, $3, $4, $5, $6, true, 1)
RETURNING `+userCols,
		id, username, email, displayName, RoleAdmin, passwordHash))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUserConflict
		}
		return nil, err
	}
	if err := d.recordGovernanceAuditTx(tx, GovernanceAuditLogInput{
		ActorID:      u.ID,
		ActorEmail:   u.Email,
		ActorRole:    u.Role,
		Action:       "auth.init",
		ResourceType: "user",
		ResourceID:   u.ID,
		Detail:       map[string]any{"username": u.Username},
	}); err != nil {
		return nil, err
	}
	if _, err := claimLegacyTrafficFilterPresetsTx(tx, u.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// MigrateLegacyAdmin converts a legacy settings.auth.password_hash installation
// into a named admin account in one atomic transaction without overwriting the
// existing password hash unless newPasswordHash is non-empty.
func (d *DB) MigrateLegacyAdmin(id, username, email, displayName, currentPassword, newPasswordHash string) (*User, error) {
	if id == "" {
		id = newUserID()
	}
	if displayName == "" {
		displayName = username
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, authInitAdvisoryLock); err != nil {
		return nil, err
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, ErrAlreadyInitialized
	}
	var legacyHash string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, legacyAuthPassKey).Scan(&legacyHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMigrationNotNeeded
		}
		return nil, err
	}
	if strings.TrimSpace(legacyHash) == "" {
		return nil, ErrMigrationNotNeeded
	}
	if err := bcrypt.CompareHashAndPassword([]byte(legacyHash), []byte(currentPassword)); err != nil {
		return nil, ErrInvalidCredentials
	}
	finalHash := legacyHash
	if strings.TrimSpace(newPasswordHash) != "" {
		finalHash = newPasswordHash
	}
	u, err := scanUser(tx.QueryRow(`
INSERT INTO users(id, username, email, display_name, role, password_hash, is_active, token_version)
VALUES ($1, $2, $3, $4, $5, $6, true, 1)
RETURNING `+userCols,
		id, username, email, displayName, RoleAdmin, finalHash))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUserConflict
		}
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, legacyAuthPassKey); err != nil {
		return nil, err
	}
	if _, err := claimLegacyTrafficFilterPresetsTx(tx, u.ID); err != nil {
		return nil, err
	}
	if err := d.recordGovernanceAuditTx(tx, GovernanceAuditLogInput{
		ActorID:      u.ID,
		ActorEmail:   u.Email,
		ActorRole:    u.Role,
		Action:       "auth.migrate",
		ResourceType: "user",
		ResourceID:   u.ID,
		Detail:       map[string]any{"username": u.Username},
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// CreateUser inserts a new user account.
func (d *DB) CreateUser(id, username, email, displayName, role, passwordHash string, isActive bool) (*User, error) {
	return d.createUser(id, username, email, displayName, role, passwordHash, isActive, nil)
}

// CreateUserAudited inserts a new user account and records the corresponding
// governance_audit_logs entry in the same SQL transaction (fail-closed).
func (d *DB) CreateUserAudited(id, username, email, displayName, role, passwordHash string, isActive bool, audit GovernanceAuditLogInput) (*User, error) {
	return d.createUser(id, username, email, displayName, role, passwordHash, isActive, &audit)
}

func (d *DB) createUser(id, username, email, displayName, role, passwordHash string, isActive bool, audit *GovernanceAuditLogInput) (*User, error) {
	if !ValidRole(role) {
		return nil, fmt.Errorf("无效角色: %s", role)
	}
	if id == "" {
		id = newUserID()
	}
	if displayName == "" {
		displayName = username
	}
	var disabledAt *time.Time
	if !isActive {
		now := time.Now().UTC()
		disabledAt = &now
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	u, err := scanUser(tx.QueryRow(`
INSERT INTO users(id, username, email, display_name, role, password_hash, is_active, token_version, disabled_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)
RETURNING `+userCols,
		id, username, email, displayName, role, passwordHash, isActive, disabledAt))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUserConflict
		}
		return nil, err
	}
	if audit != nil {
		entry := *audit
		if entry.Action == "" {
			entry.Action = "user.create"
		}
		if entry.ResourceType == "" {
			entry.ResourceType = "user"
		}
		if entry.ResourceID == "" {
			entry.ResourceID = u.ID
		}
		if entry.Detail == nil {
			entry.Detail = map[string]any{
				"username":  u.Username,
				"email":     u.Email,
				"role":      u.Role,
				"is_active": u.IsActive,
			}
		}
		if err := d.recordGovernanceAuditTx(tx, entry); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// GetUserByID returns the user with the given ID, or nil if absent.
func (d *DB) GetUserByID(id string) (*User, error) {
	return scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1`, id))
}

// GetUserByLogin matches either username or email (case-insensitive).
func (d *DB) GetUserByLogin(identifier string) (*User, error) {
	id := strings.TrimSpace(identifier)
	if id == "" {
		return nil, nil
	}
	return scanUser(d.QueryRow(`
SELECT `+userCols+` FROM users
WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)
LIMIT 1`, id))
}

// ListUsers returns all user accounts ordered by created_at ASC.
func (d *DB) ListUsers() ([]User, error) {
	rows, err := d.Query(`SELECT ` + userCols + ` FROM users ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UserUpdate holds optional fields for UpdateUser.
type UserUpdate struct {
	DisplayName  *string
	Email        *string
	Role         *string
	IsActive     *bool
	PasswordHash *string
}

// UpdateUser updates an existing user atomically with last-admin protection.
// Deactivating a user, changing their role, or resetting their password bumps
// token_version and revokes all active sessions immediately.
func (d *DB) UpdateUser(id string, upd UserUpdate) (*User, error) {
	return d.updateUser(id, upd, nil)
}

// UpdateUserAudited updates an existing user and records the corresponding
// governance_audit_logs entry in the same SQL transaction (fail-closed).
func (d *DB) UpdateUserAudited(id string, upd UserUpdate, audit GovernanceAuditLogInput) (*User, error) {
	return d.updateUser(id, upd, &audit)
}

func (d *DB) updateUser(id string, upd UserUpdate, audit *GovernanceAuditLogInput) (*User, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, lastAdminAdvisoryLock); err != nil {
		return nil, err
	}

	cur, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrUserNotFound
	}

	newDisplay := cur.DisplayName
	if upd.DisplayName != nil {
		newDisplay = strings.TrimSpace(*upd.DisplayName)
	}
	newEmail := cur.Email
	if upd.Email != nil {
		newEmail = strings.TrimSpace(*upd.Email)
	}
	newRole := cur.Role
	if upd.Role != nil {
		if !ValidRole(*upd.Role) {
			return nil, fmt.Errorf("无效角色: %s", *upd.Role)
		}
		newRole = *upd.Role
	}
	newActive := cur.IsActive
	if upd.IsActive != nil {
		newActive = *upd.IsActive
	}
	newHash := cur.PasswordHash
	if upd.PasswordHash != nil {
		newHash = *upd.PasswordHash
	}

	// Enforce last-admin protection: cannot demote or deactivate the last active admin.
	if cur.Role == RoleAdmin && cur.IsActive && (newRole != RoleAdmin || !newActive) {
		var otherAdmins int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM users WHERE role=$1 AND is_active=true AND id<>$2`,
			RoleAdmin, id,
		).Scan(&otherAdmins); err != nil {
			return nil, err
		}
		if otherAdmins == 0 {
			return nil, ErrLastAdmin
		}
	}

	revokeSessions := (!newActive && cur.IsActive) || (newRole != cur.Role) || (upd.PasswordHash != nil)
	newTokenVersion := cur.TokenVersion
	if revokeSessions {
		newTokenVersion++
	}
	var disabledAt *time.Time
	if !newActive {
		if cur.DisabledAt != nil {
			disabledAt = cur.DisabledAt
		} else {
			now := time.Now().UTC()
			disabledAt = &now
		}
	}

	updated, err := scanUser(tx.QueryRow(`
UPDATE users
   SET display_name=$2,
       email=$3,
       role=$4,
       is_active=$5,
       password_hash=$6,
       token_version=$7,
       disabled_at=$8
 WHERE id=$1
RETURNING `+userCols,
		id, newDisplay, newEmail, newRole, newActive, newHash, newTokenVersion, disabledAt))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUserConflict
		}
		return nil, err
	}

	if revokeSessions {
		revokeReason := "account_updated"
		switch {
		case !newActive && cur.IsActive:
			revokeReason = "account_disabled"
		case upd.PasswordHash != nil:
			revokeReason = "password_changed"
		case newRole != cur.Role:
			revokeReason = "role_changed"
		}
		if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now(), revoked_reason=$2 WHERE user_id=$1 AND revoked_at IS NULL`, id, revokeReason); err != nil {
			return nil, err
		}
	}

	if audit != nil {
		entry := *audit
		if entry.Action == "" {
			if upd.IsActive != nil && !*upd.IsActive {
				entry.Action = "user.deactivate"
			} else {
				entry.Action = "user.update"
			}
		}
		if entry.ResourceType == "" {
			entry.ResourceType = "user"
		}
		if entry.ResourceID == "" {
			entry.ResourceID = updated.ID
		}
		if entry.Detail == nil {
			entry.Detail = map[string]any{
				"username":           updated.Username,
				"previous_role":      cur.Role,
				"role":               updated.Role,
				"previous_is_active": cur.IsActive,
				"is_active":          updated.IsActive,
				"password_changed":   upd.PasswordHash != nil,
			}
		}
		if err := d.recordGovernanceAuditTx(tx, entry); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// DeleteUser removes a user account while enforcing last-admin protection.
func (d *DB) DeleteUser(id string) error {
	return d.deleteUser(id, nil)
}

// DeleteUserAudited removes a user account and records the corresponding
// governance_audit_logs entry in the same SQL transaction (fail-closed).
func (d *DB) DeleteUserAudited(id string, audit GovernanceAuditLogInput) error {
	return d.deleteUser(id, &audit)
}

func (d *DB) deleteUser(id string, audit *GovernanceAuditLogInput) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, lastAdminAdvisoryLock); err != nil {
		return err
	}

	cur, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return err
	}
	if cur == nil {
		return ErrUserNotFound
	}
	if cur.Role == RoleAdmin && cur.IsActive {
		var otherAdmins int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM users WHERE role=$1 AND is_active=true AND id<>$2`,
			RoleAdmin, id,
		).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id=$1`, id); err != nil {
		return err
	}
	if audit != nil {
		entry := *audit
		if entry.Action == "" {
			entry.Action = "user.delete"
		}
		if entry.ResourceType == "" {
			entry.ResourceType = "user"
		}
		if entry.ResourceID == "" {
			entry.ResourceID = id
		}
		if entry.Detail == nil {
			entry.Detail = map[string]any{
				"username": cur.Username,
				"email":    cur.Email,
				"role":     cur.Role,
			}
		}
		if err := d.recordGovernanceAuditTx(tx, entry); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateUserPassword updates a user's password hash.
func (d *DB) UpdateUserPassword(id, newPasswordHash string) error {
	res, err := d.Exec(`UPDATE users SET password_hash=$2 WHERE id=$1`, id, newPasswordHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUserNotFound
	}
	return nil
}

// ChangeUserPasswordAudited updates a user's password hash, bumps token_version,
// revokes all active sessions, and records a governance_audit_logs entry in one
// atomic SQL transaction (fail-closed).
func (d *DB) ChangeUserPasswordAudited(userID, newPasswordHash string, audit GovernanceAuditLogInput) error {
	_, err := d.ChangeUserPasswordAuditedReturningSessions(userID, newPasswordHash, "password_changed", audit)
	return err
}

// ChangeUserPasswordAuditedReturningSessions updates a user's password hash,
// bumps token_version, revokes all active sessions (recording reason), writes
// a governance_audit_logs entry in one atomic SQL transaction, and returns the
// sessions revoked by this operation.
func (d *DB) ChangeUserPasswordAuditedReturningSessions(userID, newPasswordHash, reason string, audit GovernanceAuditLogInput) ([]UserSession, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE users SET password_hash=$2, token_version=token_version+1 WHERE id=$1`, userID, newPasswordHash)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrUserNotFound
	}
	rows, err := tx.Query(`
UPDATE user_sessions
SET revoked_at=now(), revoked_reason=$2
WHERE user_id=$1 AND revoked_at IS NULL
RETURNING id, user_id, revoked_at, revoked_reason, expires_at, created_at, last_seen_at, user_agent, ip_address`,
		userID, reason,
	)
	if err != nil {
		return nil, err
	}
	var revoked []UserSession
	for rows.Next() {
		var s UserSession
		if err := rows.Scan(&s.ID, &s.UserID, &s.RevokedAt, &s.RevokedReason, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress); err != nil {
			rows.Close()
			return nil, err
		}
		revoked = append(revoked, s)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if audit.Action == "" {
		audit.Action = "user.change_password"
	}
	if audit.ResourceType == "" {
		audit.ResourceType = "user"
	}
	if audit.ResourceID == "" {
		audit.ResourceID = userID
	}
	if err := d.recordGovernanceAuditTx(tx, audit); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return revoked, nil
}

// TouchUserLogin records the latest successful login timestamp.
func (d *DB) TouchUserLogin(id string) error {
	_, err := d.Exec(`UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// CreateUserSession inserts a new session row for a user.
func (d *DB) CreateUserSession(sessionID, userID string, expiresAt time.Time, userAgent, ipAddr string) (*UserSession, error) {
	return d.CreateUserSessionWithTokenHash(sessionID, userID, "", expiresAt, userAgent, ipAddr)
}

// CreateUserSessionWithTokenHash inserts a new opaque-token session row for a
// user, storing only the SHA-256 hex digest of the opaque bearer/cookie token.
func (d *DB) CreateUserSessionWithTokenHash(sessionID, userID, tokenHash string, expiresAt time.Time, userAgent, ipAddr string) (*UserSession, error) {
	if sessionID == "" {
		sessionID = "ses-" + uuid.NewString()
	}
	var s UserSession
	err := d.QueryRow(`
INSERT INTO user_sessions(id, user_id, token_hash, expires_at, last_seen_at, user_agent, ip_address)
VALUES ($1, $2, $3, $4, now(), $5, $6)
RETURNING id, user_id, revoked_at, expires_at, created_at, last_seen_at, user_agent, ip_address`,
		sessionID, userID, tokenHash, expiresAt.UTC(), userAgent, ipAddr,
	).Scan(&s.ID, &s.UserID, &s.RevokedAt, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ValidateUserSessionByTokenHash looks up a non-revoked, non-expired session by
// SHA-256 token hash along with its owning user account. Returns (nil, nil, nil)
// when no active session matches.
func (d *DB) ValidateUserSessionByTokenHash(tokenHash string) (*UserSession, *User, error) {
	if strings.TrimSpace(tokenHash) == "" {
		return nil, nil, nil
	}
	var s UserSession
	var u User
	err := d.QueryRow(`
SELECT s.id, s.user_id, s.revoked_at, s.expires_at, s.created_at, s.last_seen_at, s.user_agent, s.ip_address,
       u.id, u.username, u.email, u.display_name, u.role, u.password_hash, u.is_active, u.token_version, u.created_at, u.updated_at, u.disabled_at, u.last_login_at
FROM user_sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at > now()`,
		tokenHash,
	).Scan(
		&s.ID, &s.UserID, &s.RevokedAt, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress,
		&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.PasswordHash, &u.IsActive, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt, &u.DisabledAt, &u.LastLoginAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &s, &u, nil
}

// RevokeUserSessionByTokenHash revokes a single active session identified by
// its SHA-256 token hash and returns the revoked row (or nil if not active).
func (d *DB) RevokeUserSessionByTokenHash(tokenHash, reason string) (*UserSession, error) {
	if strings.TrimSpace(tokenHash) == "" {
		return nil, nil
	}
	var s UserSession
	err := d.QueryRow(`
UPDATE user_sessions
SET revoked_at=now(), revoked_reason=$2
WHERE token_hash=$1 AND revoked_at IS NULL
RETURNING id, user_id, revoked_at, revoked_reason, expires_at, created_at, last_seen_at, user_agent, ip_address`,
		tokenHash, reason,
	).Scan(&s.ID, &s.UserID, &s.RevokedAt, &s.RevokedReason, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// GetActiveSession returns a non-revoked, non-expired session for (sessionID, userID), or nil.
func (d *DB) GetActiveSession(sessionID, userID string) (*UserSession, error) {
	var s UserSession
	err := d.QueryRow(`
SELECT id, user_id, revoked_at, expires_at, created_at, last_seen_at, user_agent, ip_address
FROM user_sessions
WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at > now()`,
		sessionID, userID,
	).Scan(&s.ID, &s.UserID, &s.RevokedAt, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// RevokeSession revokes a single session by ID.
func (d *DB) RevokeSession(sessionID string) error {
	_, err := d.Exec(`UPDATE user_sessions SET revoked_at=COALESCE(revoked_at, now()) WHERE id=$1`, sessionID)
	return err
}

// RevokeAllUserSessions revokes all active sessions for a user and increments
// token_version so all outstanding JWTs are immediately invalidated.
func (d *DB) RevokeAllUserSessions(userID string) error {
	return d.revokeAllUserSessions(userID, nil)
}

// RevokeAllUserSessionsAudited revokes all active sessions for a user, bumps
// token_version, and records a governance_audit_logs entry in one atomic SQL
// transaction (fail-closed).
func (d *DB) RevokeAllUserSessionsAudited(userID string, audit GovernanceAuditLogInput) error {
	return d.revokeAllUserSessions(userID, &audit)
}

func (d *DB) revokeAllUserSessions(userID string, audit *GovernanceAuditLogInput) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE users SET token_version=token_version+1 WHERE id=$1`, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUserNotFound
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now(), revoked_reason='admin_revoked' WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	if audit != nil {
		entry := *audit
		if entry.Action == "" {
			entry.Action = "user.revoke_sessions"
		}
		if entry.ResourceType == "" {
			entry.ResourceType = "user"
		}
		if entry.ResourceID == "" {
			entry.ResourceID = userID
		}
		if err := d.recordGovernanceAuditTx(tx, entry); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListUserSessions returns recent sessions for a user.
func (d *DB) ListUserSessions(userID string, limit int) ([]UserSession, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, user_id, revoked_at, revoked_reason, expires_at, created_at, last_seen_at, user_agent, ip_address
FROM user_sessions
WHERE user_id=$1
ORDER BY created_at DESC
LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserSession{}
	for rows.Next() {
		var s UserSession
		if err := rows.Scan(&s.ID, &s.UserID, &s.RevokedAt, &s.RevokedReason, &s.ExpiresAt, &s.CreatedAt, &s.LastSeenAt, &s.UserAgent, &s.IPAddress); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func marshalAuditDetail(detail any) (json.RawMessage, error) {
	if detail == nil {
		return json.RawMessage("{}"), nil
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || string(b) == "null" {
		return json.RawMessage("{}"), nil
	}
	redacted, err := redact.Default().RedactJSON(b)
	if err != nil {
		return json.RawMessage(b), nil
	}
	return json.RawMessage(redacted), nil
}

func (d *DB) recordGovernanceAuditTx(tx *sql.Tx, entry GovernanceAuditLogInput) error {
	return d.recordGovernanceAuditTxContext(context.Background(), tx, entry)
}

func (d *DB) recordGovernanceAuditTxContext(ctx context.Context, tx *sql.Tx, entry GovernanceAuditLogInput) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if d.governanceAuditLogWriteHook != nil {
		if err := d.governanceAuditLogWriteHook(tx, entry); err != nil {
			return err
		}
	}
	raw, err := marshalAuditDetail(entry.Detail)
	if err != nil {
		return fmt.Errorf("marshal governance audit detail: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO governance_audit_logs(actor_id, actor_email, actor_role, action, resource_type, resource_id, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		entry.ActorID, entry.ActorEmail, entry.ActorRole, entry.Action, entry.ResourceType, entry.ResourceID, raw)
	return err
}

// RecordGovernanceAudit persists an immutable audit record attributed to a verified actor.
func (d *DB) RecordGovernanceAudit(actorID, actorEmail, actorRole, action, resourceType, resourceID string, detail any) error {
	entry := GovernanceAuditLogInput{
		ActorID:      actorID,
		ActorEmail:   actorEmail,
		ActorRole:    actorRole,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Detail:       detail,
	}
	if d.governanceAuditLogWriteHook != nil {
		if err := d.governanceAuditLogWriteHook(nil, entry); err != nil {
			return err
		}
	}
	raw, err := marshalAuditDetail(detail)
	if err != nil {
		return fmt.Errorf("marshal governance audit detail: %w", err)
	}
	_, err = d.Exec(`
INSERT INTO governance_audit_logs(actor_id, actor_email, actor_role, action, resource_type, resource_id, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		actorID, actorEmail, actorRole, action, resourceType, resourceID, raw)
	return err
}

// ListGovernanceAuditLogs returns recent governance audit entries, newest first.
func (d *DB) ListGovernanceAuditLogs(limit int) ([]GovernanceAuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, actor_id, actor_email, actor_role, action, resource_type, resource_id, detail, created_at
FROM governance_audit_logs
ORDER BY id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GovernanceAuditLog{}
	for rows.Next() {
		var entry GovernanceAuditLog
		if err := rows.Scan(
			&entry.ID, &entry.ActorID, &entry.ActorEmail, &entry.ActorRole,
			&entry.Action, &entry.ResourceType, &entry.ResourceID, &entry.Detail, &entry.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}
