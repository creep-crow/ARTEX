package db

import (
	"database/sql"
	"time"
)

// AuthAuditEvent represents a structured authentication/session audit record.
// Raw session tokens, plaintext passwords, password hashes, and unverified
// login input must never be written into any field of this struct.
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
