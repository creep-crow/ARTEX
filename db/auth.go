package db

import (
	"database/sql"
	"strings"
	"time"
)

// AuthSession represents a server-side opaque session stored in PostgreSQL.
// Only the SHA-256 hash of the raw session token is persisted; the raw token
// is never stored in the database.
type AuthSession struct {
	ID            int64      `json:"id"`
	SessionID     string     `json:"session_id"`
	TokenHash     string     `json:"-"`
	Subject       string     `json:"subject"`
	Role          string     `json:"role,omitempty"`
	SourceIP      string     `json:"source_ip"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
}

// AuthAuditEvent represents a structured authentication/session audit record.
// Raw session tokens, plaintext passwords, and password hashes must never be
// written into any field of this struct.
type AuthAuditEvent struct {
	ID        int64      `json:"id,omitempty"`
	Event     string     `json:"event"`
	Actor     string     `json:"actor"`
	Subject   string     `json:"subject"`
	SessionID string     `json:"session_id"`
	Reason    string     `json:"reason"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	SourceIP  string     `json:"source_ip"`
	Transport string     `json:"transport"`
	CreatedAt time.Time  `json:"created_at,omitempty"`
}

// CreateAuthSession persists a new session row keyed by its SHA-256 token hash
// with the default admin role.
func (d *DB) CreateAuthSession(sessionID, tokenHash, subject, sourceIP string, expiresAt time.Time) (*AuthSession, error) {
	return d.CreateAuthSessionWithRole(sessionID, tokenHash, subject, "admin", sourceIP, expiresAt)
}

// CreateAuthSessionWithRole persists a new session row keyed by its SHA-256
// token hash with an explicit actor role.
func (d *DB) CreateAuthSessionWithRole(sessionID, tokenHash, subject, role, sourceIP string, expiresAt time.Time) (*AuthSession, error) {
	role = strings.TrimSpace(role)
	if role == "" {
		role = "admin"
	}
	var s AuthSession
	err := d.QueryRow(`
INSERT INTO auth_sessions (session_id, token_hash, subject, role, source_ip, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, session_id, token_hash, subject, role, source_ip, created_at, expires_at`,
		sessionID, tokenHash, subject, role, sourceIP, expiresAt.UTC(),
	).Scan(&s.ID, &s.SessionID, &s.TokenHash, &s.Subject, &s.Role, &s.SourceIP, &s.CreatedAt, &s.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ValidateAuthSession looks up an active (non-revoked, non-expired) session by
// its SHA-256 token hash. Returns (nil, nil) when no active session matches.
func (d *DB) ValidateAuthSession(tokenHash string) (*AuthSession, error) {
	var s AuthSession
	err := d.QueryRow(`
SELECT id, session_id, token_hash, subject, role, source_ip, created_at, expires_at
FROM auth_sessions
WHERE token_hash = $1
  AND revoked_at IS NULL
  AND expires_at > now()`,
		tokenHash,
	).Scan(&s.ID, &s.SessionID, &s.TokenHash, &s.Subject, &s.Role, &s.SourceIP, &s.CreatedAt, &s.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// RevokeAuthSessionByHash marks a single active session revoked with the given
// reason. Returns (nil, nil) when no active session matches tokenHash.
func (d *DB) RevokeAuthSessionByHash(tokenHash, reason string) (*AuthSession, error) {
	var s AuthSession
	var revokedAt time.Time
	err := d.QueryRow(`
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = $2
WHERE token_hash = $1 AND revoked_at IS NULL
RETURNING id, session_id, token_hash, subject, role, source_ip, created_at, expires_at, revoked_at, revoked_reason`,
		tokenHash, reason,
	).Scan(&s.ID, &s.SessionID, &s.TokenHash, &s.Subject, &s.Role, &s.SourceIP, &s.CreatedAt, &s.ExpiresAt, &revokedAt, &s.RevokedReason)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.RevokedAt = &revokedAt
	return &s, nil
}

// RevokeAllAuthSessions marks all currently active sessions revoked with the
// given reason and returns the revoked session rows.
func (d *DB) RevokeAllAuthSessions(reason string) ([]AuthSession, error) {
	rows, err := d.Query(`
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = $1
WHERE revoked_at IS NULL
RETURNING id, session_id, token_hash, subject, role, source_ip, created_at, expires_at, revoked_at, revoked_reason`,
		reason,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var revoked []AuthSession
	for rows.Next() {
		var s AuthSession
		var revokedAt time.Time
		if err := rows.Scan(&s.ID, &s.SessionID, &s.TokenHash, &s.Subject, &s.Role, &s.SourceIP, &s.CreatedAt, &s.ExpiresAt, &revokedAt, &s.RevokedReason); err != nil {
			return nil, err
		}
		t := revokedAt
		s.RevokedAt = &t
		revoked = append(revoked, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return revoked, nil
}

// UpdatePasswordAndRevokeAllSessions atomically updates the password hash
// setting and revokes all currently active sessions in a single transaction.
// If either write fails, both changes are rolled back.
func (d *DB) UpdatePasswordAndRevokeAllSessions(settingKey, passwordHash, reason string) ([]AuthSession, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		settingKey, passwordHash,
	); err != nil {
		return nil, err
	}

	rows, err := tx.Query(`
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = $1
WHERE revoked_at IS NULL
RETURNING id, session_id, token_hash, subject, role, source_ip, created_at, expires_at, revoked_at, revoked_reason`,
		reason,
	)
	if err != nil {
		return nil, err
	}

	var revoked []AuthSession
	for rows.Next() {
		var s AuthSession
		var revokedAt time.Time
		if err := rows.Scan(&s.ID, &s.SessionID, &s.TokenHash, &s.Subject, &s.Role, &s.SourceIP, &s.CreatedAt, &s.ExpiresAt, &revokedAt, &s.RevokedReason); err != nil {
			_ = rows.Close()
			return nil, err
		}
		t := revokedAt
		s.RevokedAt = &t
		revoked = append(revoked, s)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return revoked, nil
}

// RecordAuthAuditEvent inserts a structured authentication audit event.
func (d *DB) RecordAuthAuditEvent(ev AuthAuditEvent) (*AuthAuditEvent, error) {
	var out AuthAuditEvent
	var revokedAt sql.NullTime
	err := d.QueryRow(`
INSERT INTO auth_audit_events (event, actor, subject, session_id, reason, revoked_at, source_ip, transport)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, event, actor, subject, session_id, reason, revoked_at, source_ip, transport, created_at`,
		ev.Event, ev.Actor, ev.Subject, ev.SessionID, ev.Reason, ev.RevokedAt, ev.SourceIP, ev.Transport,
	).Scan(&out.ID, &out.Event, &out.Actor, &out.Subject, &out.SessionID, &out.Reason, &revokedAt, &out.SourceIP, &out.Transport, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		out.RevokedAt = &t
	}
	return &out, nil
}

// ListAuthAuditEvents returns the most recent authentication audit events (newest first).
func (d *DB) ListAuthAuditEvents(limit int) ([]AuthAuditEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, event, actor, subject, session_id, reason, revoked_at, source_ip, transport, created_at
FROM auth_audit_events
ORDER BY id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuthAuditEvent
	for rows.Next() {
		var ev AuthAuditEvent
		var revokedAt sql.NullTime
		if err := rows.Scan(&ev.ID, &ev.Event, &ev.Actor, &ev.Subject, &ev.SessionID, &ev.Reason, &revokedAt, &ev.SourceIP, &ev.Transport, &ev.CreatedAt); err != nil {
			return nil, err
		}
		if revokedAt.Valid {
			t := revokedAt.Time
			ev.RevokedAt = &t
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return events, nil
}
