package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// testAuthToken creates a real PostgreSQL user+session with the requested role
// (cleaned up automatically when t finishes) and returns a signed JWT.
// For DB-less unit tests (s.m == nil || s.m.pg == nil), it enables
// s.allowStatelessTestAuth and returns a valid stateless test JWT.
func testAuthToken(t *testing.T, s *Server, role string) (string, *db.User) {
	t.Helper()
	uid := "usr-test-" + uuid.NewString()[:8]
	username := fmt.Sprintf("test_%s_%s", role, uid[len(uid)-6:])
	email := username + "@example.invalid"
	sessID := "ses-test-" + uuid.NewString()[:8]

	if s.m == nil || s.m.pg == nil {
		s.allowStatelessTestAuth = true
		u := &db.User{
			ID:           uid,
			Username:     username,
			Email:        email,
			DisplayName:  username,
			Role:         role,
			IsActive:     true,
			TokenVersion: 1,
		}
		tok, err := signJWT(s.jwtKey, u, sessID)
		if err != nil {
			t.Fatalf("signJWT: %v", err)
		}
		return tok, u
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
	if _, err := s.m.pg.CreateUserSession(sessID, u.ID, time.Now().UTC().Add(time.Hour), "go-test", "127.0.0.1"); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	tok, err := signJWT(s.jwtKey, u, sessID)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	return tok, u
}

func testAdminToken(t *testing.T, s *Server) string {
	t.Helper()
	tok, _ := testAuthToken(t, s, db.RoleAdmin)
	return tok
}
