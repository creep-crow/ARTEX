package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func TestAuthSessionLifecycleAndRevocation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	sessID1 := "test-ses-1-" + suffix
	sessID2 := "test-ses-2-" + suffix
	expiredID := "test-ses-exp-" + suffix
	hash1 := sha256Hex("raw-token-1-" + suffix)
	hash2 := sha256Hex("raw-token-2-" + suffix)
	hashExp := sha256Hex("raw-token-exp-" + suffix)

	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM auth_sessions WHERE session_id IN ($1, $2, $3)`, sessID1, sessID2, expiredID)
	})

	s1, err := d.CreateAuthSession(sessID1, hash1, "ARTEX", "198.51.100.10", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateAuthSession(1): %v", err)
	}
	if s1.SessionID != sessID1 || s1.Subject != "ARTEX" || s1.SourceIP != "198.51.100.10" {
		t.Fatalf("unexpected created session: %+v", s1)
	}

	if _, err := d.CreateAuthSession(sessID2, hash2, "ARTEX", "198.51.100.11", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateAuthSession(2): %v", err)
	}
	if _, err := d.CreateAuthSession(expiredID, hashExp, "ARTEX", "198.51.100.12", time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("CreateAuthSession(expired): %v", err)
	}

	got, err := d.ValidateAuthSession(hash1)
	if err != nil {
		t.Fatalf("ValidateAuthSession(1): %v", err)
	}
	if got == nil || got.SessionID != sessID1 {
		t.Fatalf("expected active session %q, got %+v", sessID1, got)
	}

	// Expired session must not validate.
	expGot, err := d.ValidateAuthSession(hashExp)
	if err != nil {
		t.Fatalf("ValidateAuthSession(expired): %v", err)
	}
	if expGot != nil {
		t.Fatalf("expected nil for expired session, got %+v", expGot)
	}

	// Single-session revocation.
	revoked, err := d.RevokeAuthSessionByHash(hash1, "user_logout")
	if err != nil {
		t.Fatalf("RevokeAuthSessionByHash: %v", err)
	}
	if revoked == nil || revoked.RevokedAt == nil || revoked.RevokedReason != "user_logout" {
		t.Fatalf("unexpected revoked session: %+v", revoked)
	}

	// Revoked session must immediately fail validation.
	afterLogout, err := d.ValidateAuthSession(hash1)
	if err != nil {
		t.Fatalf("ValidateAuthSession(after logout): %v", err)
	}
	if afterLogout != nil {
		t.Fatalf("expected nil after logout revocation, got %+v", afterLogout)
	}

	// Session 2 is still active until bulk revocation.
	stillActive, err := d.ValidateAuthSession(hash2)
	if err != nil || stillActive == nil {
		t.Fatalf("expected session 2 to remain active, got %+v err=%v", stillActive, err)
	}

	// Bulk revocation revokes remaining active sessions.
	revokedAll, err := d.RevokeAllAuthSessions("password_changed")
	if err != nil {
		t.Fatalf("RevokeAllAuthSessions: %v", err)
	}
	found2 := false
	for _, r := range revokedAll {
		if r.SessionID == sessID2 {
			found2 = true
			if r.RevokedAt == nil || r.RevokedReason != "password_changed" {
				t.Fatalf("unexpected bulk revoked row: %+v", r)
			}
		}
	}
	if !found2 {
		t.Fatalf("expected session %q in bulk revoked list, got %+v", sessID2, revokedAll)
	}

	afterBulk, err := d.ValidateAuthSession(hash2)
	if err != nil || afterBulk != nil {
		t.Fatalf("expected session 2 invalid after bulk revoke, got %+v err=%v", afterBulk, err)
	}
}

func TestAuthAuditEventPersistenceAndSyntheticSchema(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	revokedAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ev := AuthAuditEvent{
		Event:     "session.revoked",
		Actor:     "reviewer.alice@example.invalid",
		Subject:   "reviewer.alice@example.invalid",
		SessionID: "syn-jti-001",
		Reason:    "password_changed",
		RevokedAt: &revokedAt,
		SourceIP:  "198.51.100.10",
		Transport: "cookie_httponly_secure",
	}

	saved, err := d.RecordAuthAuditEvent(ev)
	if err != nil {
		t.Fatalf("RecordAuthAuditEvent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM auth_audit_events WHERE id=$1`, saved.ID)
	})

	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	wantFields := map[string]string{
		"event":      "session.revoked",
		"actor":      "reviewer.alice@example.invalid",
		"subject":    "reviewer.alice@example.invalid",
		"session_id": "syn-jti-001",
		"reason":     "password_changed",
		"source_ip":  "198.51.100.10",
		"transport":  "cookie_httponly_secure",
	}
	for k, want := range wantFields {
		if got, _ := payload[k].(string); got != want {
			t.Fatalf("audit field %q = %q, want %q (payload=%s)", k, got, want, string(raw))
		}
	}
	if _, ok := payload["revoked_at"].(string); !ok {
		t.Fatalf("expected revoked_at timestamp in JSON payload: %s", string(raw))
	}

	listed, err := d.ListAuthAuditEvents(10)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	found := false
	for _, item := range listed {
		if item.ID == saved.ID {
			found = true
			if item.SessionID != "syn-jti-001" || item.SourceIP != "198.51.100.10" || item.Transport != "cookie_httponly_secure" {
				t.Fatalf("unexpected listed audit event: %+v", item)
			}
		}
	}
	if !found {
		t.Fatalf("saved audit event id=%d not found in ListAuthAuditEvents", saved.ID)
	}
}
