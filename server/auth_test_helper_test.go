package server

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// testAuthToken creates a real PostgreSQL user + opaque session (stored by
// SHA-256 token_hash in user_sessions, cleaned up automatically when t finishes)
// with the requested role and returns the raw opaque token.
// For DB-less unit tests (s.m == nil || s.m.pg == nil), it attaches an
// in-memory opaque session store (s.authStore) and issues an opaque token.
func testAuthToken(t *testing.T, s *Server, role string) (string, *db.User) {
	t.Helper()
	uid := "usr-test-" + uuid.NewString()[:8]
	username := fmt.Sprintf("test_%s_%s", role, uid[len(uid)-6:])
	email := username + "@example.invalid"
	sessID := "ses-test-" + uuid.NewString()[:8]

	rawToken, err := generateOpaqueToken()
	if err != nil {
		t.Fatalf("generateOpaqueToken: %v", err)
	}
	tokenHash := hashSessionToken(rawToken)

	if s.m == nil || s.m.pg == nil {
		s.authMu.Lock()
		if s.authStore == nil {
			s.authStore = newMemoryAuthStore()
		}
		store := s.authStore
		s.authMu.Unlock()
		u := &db.User{
			ID:           uid,
			Username:     username,
			Email:        email,
			DisplayName:  username,
			Role:         role,
			IsActive:     true,
			TokenVersion: 1,
		}
		if _, err := store.CreateAuthSessionWithRole(sessID, tokenHash, u.ID, role, "127.0.0.1", time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatalf("CreateAuthSessionWithRole: %v", err)
		}
		return rawToken, u
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-1234"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	u, err := s.m.pg.CreateUser(uid, username, email, username, role, string(hash), true)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", role, err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID)
	})
	if _, err := s.m.pg.CreateUserSessionWithTokenHash(sessID, u.ID, tokenHash, time.Now().UTC().Add(time.Hour), "go-test", "127.0.0.1"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash: %v", err)
	}
	return rawToken, u
}

func testAdminToken(t *testing.T, s *Server) string {
	t.Helper()
	tok, _ := testAuthToken(t, s, db.RoleAdmin)
	return tok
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
