package server

import (
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// issueTestSessionToken creates a real PostgreSQL-backed session (or uses an
// injected authStore) for HTTP API tests that exercise protected endpoints.
func issueTestSessionToken(t *testing.T, s *Server) string {
	t.Helper()
	return issueTestSessionTokenForSubject(t, s, authSubject)
}

// issueTestSessionTokenForSubject creates a session token bound to a specific
// subject (e.g. a synthetic reviewer identity in audit tests).
func issueTestSessionTokenForSubject(t *testing.T, s *Server, subject string) string {
	t.Helper()
	return issueTestSessionTokenForActor(t, s, subject, defaultAuthRole)
}

// issueTestSessionTokenForActor creates a session token bound to a specific
// subject and role in PostgreSQL (or the injected authStore).
func issueTestSessionTokenForActor(t *testing.T, s *Server, subject, role string) string {
	t.Helper()
	store := s.sessionStore()
	if store == nil {
		t.Fatal("issueTestSessionTokenForActor: server has no session store")
	}
	rawToken, err := generateOpaqueToken()
	if err != nil {
		t.Fatalf("generateOpaqueToken: %v", err)
	}
	sessionID, err := generateSessionID()
	if err != nil {
		t.Fatalf("generateSessionID: %v", err)
	}
	tokenHash := hashSessionToken(rawToken)
	if _, err := store.CreateAuthSessionWithRole(sessionID, tokenHash, subject, role, "127.0.0.1", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateAuthSessionWithRole: %v", err)
	}
	if s.m != nil && s.m.pg != nil && s.authStore == nil {
		pg := s.m.pg
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM auth_sessions WHERE session_id=$1`, sessionID)
		})
	}
	return rawToken
}

type memoryAuthStore struct {
	mu       sync.Mutex
	sessions map[string]*db.AuthSession
	audits   []db.AuthAuditEvent
}

func newMemoryAuthStore() *memoryAuthStore {
	return &memoryAuthStore{
		sessions: make(map[string]*db.AuthSession),
	}
}

func (m *memoryAuthStore) CreateAuthSession(sessionID, tokenHash, subject, sourceIP string, expiresAt time.Time) (*db.AuthSession, error) {
	return m.CreateAuthSessionWithRole(sessionID, tokenHash, subject, defaultAuthRole, sourceIP, expiresAt)
}

func (m *memoryAuthStore) CreateAuthSessionWithRole(sessionID, tokenHash, subject, role, sourceIP string, expiresAt time.Time) (*db.AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if role == "" {
		role = defaultAuthRole
	}
	s := &db.AuthSession{
		ID:        int64(len(m.sessions) + 1),
		SessionID: sessionID,
		TokenHash: tokenHash,
		Subject:   subject,
		Role:      role,
		SourceIP:  sourceIP,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt.UTC(),
	}
	m.sessions[tokenHash] = s
	cp := *s
	return &cp, nil
}

func (m *memoryAuthStore) ValidateAuthSession(tokenHash string) (*db.AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[tokenHash]
	if s == nil || s.RevokedAt != nil || !s.ExpiresAt.After(time.Now()) {
		return nil, nil
	}
	cp := *s
	return &cp, nil
}

func (m *memoryAuthStore) RevokeAuthSessionByHash(tokenHash, reason string) (*db.AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[tokenHash]
	if s == nil || s.RevokedAt != nil {
		return nil, nil
	}
	now := time.Now().UTC()
	s.RevokedAt = &now
	s.RevokedReason = reason
	cp := *s
	return &cp, nil
}

func (m *memoryAuthStore) RevokeAllAuthSessions(reason string) ([]db.AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var revoked []db.AuthSession
	for _, s := range m.sessions {
		if s.RevokedAt == nil {
			t := now
			s.RevokedAt = &t
			s.RevokedReason = reason
			revoked = append(revoked, *s)
		}
	}
	return revoked, nil
}

func (m *memoryAuthStore) RecordAuthAuditEvent(ev db.AuthAuditEvent) (*db.AuthAuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev.ID = int64(len(m.audits) + 1)
	ev.CreatedAt = time.Now().UTC()
	m.audits = append(m.audits, ev)
	cp := ev
	return &cp, nil
}
