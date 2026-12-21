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
		actor := Actor{
			ID:          u.ID,
			Username:    u.Username,
			Email:       u.Email,
			DisplayName: u.DisplayName,
			Role:        u.Role,
			SessionID:   sessID,
		}
		if err := store.CreateUserSessionForActor(sessID, tokenHash, actor, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatalf("CreateUserSessionForActor: %v", err)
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

type memorySessionEntry struct {
	session db.UserSession
	actor   Actor
}

type memoryAuthStore struct {
	mu       sync.Mutex
	sessions map[string]*memorySessionEntry
	audits   []db.AuthAuditEvent
}

func newMemoryAuthStore() *memoryAuthStore {
	return &memoryAuthStore{
		sessions: make(map[string]*memorySessionEntry),
	}
}

func (m *memoryAuthStore) CreateUserSessionForActor(sessionID, tokenHash string, actor Actor, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if actor.Role == "" {
		actor.Role = defaultAuthRole
	}
	actor.SessionID = sessionID
	m.sessions[tokenHash] = &memorySessionEntry{
		session: db.UserSession{
			ID:        sessionID,
			UserID:    actor.ID,
			CreatedAt: time.Now().UTC(),
			ExpiresAt: expiresAt.UTC(),
			IPAddress: "127.0.0.1",
		},
		actor: actor,
	}
	return nil
}

func (m *memoryAuthStore) ValidateUserSessionByTokenHash(tokenHash string) (*Actor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := m.sessions[tokenHash]
	if entry == nil || entry.session.RevokedAt != nil || !entry.session.ExpiresAt.After(time.Now()) {
		return nil, nil
	}
	cp := entry.actor
	return &cp, nil
}

func (m *memoryAuthStore) RevokeUserSessionByTokenHash(tokenHash, reason string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := m.sessions[tokenHash]
	if entry == nil || entry.session.RevokedAt != nil {
		return nil, nil
	}
	now := time.Now().UTC()
	entry.session.RevokedAt = &now
	entry.session.RevokedReason = reason
	cp := entry.session
	return &cp, nil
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
