package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var dbAuthTestSchemaSeq atomic.Uint64

func isolatedSessionTestDSN(t *testing.T) (isolatedDSN, schema string) {
	t.Helper()
	baseDSN := strings.TrimSpace(os.Getenv("ARTEX_TEST_PG_DSN"))
	if baseDSN == "" {
		baseDSN = strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	}
	if baseDSN == "" {
		t.Skipf("skipping auth DB test: set ARTEX_TEST_PG_DSN or ARTEX_PG_DSN to run in an isolated PostgreSQL schema")
	}
	admin, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if err := admin.Ping(); err != nil {
		_ = admin.Close()
		t.Skipf("postgres unavailable (%v)", err)
	}

	seq := dbAuthTestSchemaSeq.Add(1)
	schema = fmt.Sprintf("artex_db_auth_test_%d_%d", time.Now().UnixNano(), seq)
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		_ = admin.Close()
		t.Skipf("cannot create isolated auth test schema %s (%v)", schema, err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop isolated auth test schema %s: %v", schema, err)
		}
		_ = admin.Close()
	})

	if strings.Contains(baseDSN, "://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			t.Fatalf("parse base DSN: %v", err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String(), schema
	}
	return baseDSN + " search_path=" + schema, schema
}

func openIsolatedSessionTestDB(t *testing.T) (*DB, string) {
	t.Helper()
	dsn, schema := isolatedSessionTestDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open isolated auth schema %s: %v", schema, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	var curSchema string
	if err := d.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("verify current_schema: %v", err)
	}
	if curSchema != schema {
		t.Fatalf("expected isolated schema %q, got %q", schema, curSchema)
	}
	return d, dsn
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func TestUserSessionLifecycleAndMultiUserIsolation(t *testing.T) {
	d, _ := openIsolatedSessionTestDB(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	alice, err := d.CreateUser("usr-alice-"+suffix, "alice_"+suffix, "alice."+suffix+"@example.invalid", "Alice", RoleOperator, "$2a$10$oldhashalice00000000000000000000000000000000000000000", true)
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}
	bob, err := d.CreateUser("usr-bob-"+suffix, "bob_"+suffix, "bob."+suffix+"@example.invalid", "Bob", RoleReviewer, "$2a$10$oldhashbob0000000000000000000000000000000000000000000", true)
	if err != nil {
		t.Fatalf("CreateUser(bob): %v", err)
	}

	aliceSes1 := "ses-alice-1-" + suffix
	aliceSes2 := "ses-alice-2-" + suffix
	aliceExp := "ses-alice-exp-" + suffix
	bobSes1 := "ses-bob-1-" + suffix
	bobSes2 := "ses-bob-2-" + suffix

	aliceHash1 := sha256Hex("raw-alice-1-" + suffix)
	aliceHash2 := sha256Hex("raw-alice-2-" + suffix)
	aliceHashExp := sha256Hex("raw-alice-exp-" + suffix)
	bobHash1 := sha256Hex("raw-bob-1-" + suffix)
	bobHash2 := sha256Hex("raw-bob-2-" + suffix)

	s1, err := d.CreateUserSessionWithTokenHash(aliceSes1, alice.ID, aliceHash1, time.Now().Add(time.Hour), "ua-1", "198.51.100.10")
	if err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(alice1): %v", err)
	}
	if s1.ID != aliceSes1 || s1.UserID != alice.ID || s1.IPAddress != "198.51.100.10" {
		t.Fatalf("unexpected created session: %+v", s1)
	}
	if _, err := d.CreateUserSessionWithTokenHash(aliceSes2, alice.ID, aliceHash2, time.Now().Add(time.Hour), "ua-2", "198.51.100.11"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(alice2): %v", err)
	}
	if _, err := d.CreateUserSessionWithTokenHash(aliceExp, alice.ID, aliceHashExp, time.Now().Add(-time.Minute), "ua-exp", "198.51.100.12"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(aliceExp): %v", err)
	}
	if _, err := d.CreateUserSessionWithTokenHash(bobSes1, bob.ID, bobHash1, time.Now().Add(time.Hour), "ua-b1", "198.51.100.20"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(bob1): %v", err)
	}
	if _, err := d.CreateUserSessionWithTokenHash(bobSes2, bob.ID, bobHash2, time.Now().Add(time.Hour), "ua-b2", "198.51.100.21"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(bob2): %v", err)
	}

	gotSess, gotUser, err := d.ValidateUserSessionByTokenHash(aliceHash1)
	if err != nil {
		t.Fatalf("ValidateUserSessionByTokenHash(alice1): %v", err)
	}
	if gotSess == nil || gotSess.ID != aliceSes1 || gotUser == nil || gotUser.ID != alice.ID {
		t.Fatalf("expected active alice1 session, got sess=%+v user=%+v", gotSess, gotUser)
	}

	// Expired session must not validate.
	expSess, expUser, err := d.ValidateUserSessionByTokenHash(aliceHashExp)
	if err != nil {
		t.Fatalf("ValidateUserSessionByTokenHash(expired): %v", err)
	}
	if expSess != nil || expUser != nil {
		t.Fatalf("expected nil for expired session, got sess=%+v user=%+v", expSess, expUser)
	}

	// Single-session revocation (logout) revokes ONLY aliceSes1; aliceSes2 and bob's sessions remain active.
	revoked, err := d.RevokeUserSessionByTokenHash(aliceHash1, "user_logout")
	if err != nil {
		t.Fatalf("RevokeUserSessionByTokenHash: %v", err)
	}
	if revoked == nil || revoked.RevokedAt == nil || revoked.RevokedReason != "user_logout" {
		t.Fatalf("unexpected revoked session: %+v", revoked)
	}
	if s, _, err := d.ValidateUserSessionByTokenHash(aliceHash1); err != nil || s != nil {
		t.Fatalf("expected alice1 invalid after logout, got %+v err=%v", s, err)
	}
	for name, h := range map[string]string{"alice2": aliceHash2, "bob1": bobHash1, "bob2": bobHash2} {
		if s, _, err := d.ValidateUserSessionByTokenHash(h); err != nil || s == nil {
			t.Fatalf("expected %s to remain active after alice1 logout, got %+v err=%v", name, s, err)
		}
	}

	// Password change revokes ONLY alice's remaining active session(s); bob's sessions stay active.
	revokedAlice, err := d.ChangeUserPasswordAuditedReturningSessions(alice.ID, "$2a$10$newhashalice000000000000000000000000000000000000000000", "password_changed", GovernanceAuditLogInput{
		ActorID:      alice.ID,
		ActorEmail:   alice.Email,
		ActorRole:    alice.Role,
		Action:       "user.change_password",
		ResourceType: "user",
		ResourceID:   alice.ID,
	})
	if err != nil {
		t.Fatalf("ChangeUserPasswordAuditedReturningSessions(alice): %v", err)
	}
	foundAlice2 := false
	for _, r := range revokedAlice {
		if r.UserID != alice.ID {
			t.Fatalf("password change for alice unexpectedly revoked session of user %q: %+v", r.UserID, r)
		}
		if r.ID == aliceSes1 {
			t.Fatalf("already-revoked aliceSes1 should not be re-revoked: %+v", r)
		}
		if r.ID == aliceSes2 {
			foundAlice2 = true
			if r.RevokedAt == nil || r.RevokedReason != "password_changed" {
				t.Fatalf("unexpected revoked aliceSes2 row: %+v", r)
			}
		}
	}
	if !foundAlice2 {
		t.Fatalf("expected aliceSes2 in revoked list, got %+v", revokedAlice)
	}
	if s, _, err := d.ValidateUserSessionByTokenHash(aliceHash2); err != nil || s != nil {
		t.Fatalf("expected alice2 invalid after password change, got %+v err=%v", s, err)
	}
	for name, h := range map[string]string{"bob1": bobHash1, "bob2": bobHash2} {
		if s, _, err := d.ValidateUserSessionByTokenHash(h); err != nil || s == nil {
			t.Fatalf("expected %s to remain active after alice password change, got %+v err=%v", name, s, err)
		}
	}

	// Create a fresh session for alice, then admin-revoke bob's sessions: alice's fresh session must remain active.
	aliceSes3 := "ses-alice-3-" + suffix
	aliceHash3 := sha256Hex("raw-alice-3-" + suffix)
	if _, err := d.CreateUserSessionWithTokenHash(aliceSes3, alice.ID, aliceHash3, time.Now().Add(time.Hour), "ua-3", "198.51.100.13"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(alice3): %v", err)
	}
	if err := d.RevokeAllUserSessionsAudited(bob.ID, GovernanceAuditLogInput{
		ActorID:      "usr-admin-test",
		ActorEmail:   "admin@example.invalid",
		ActorRole:    RoleAdmin,
		Action:       "user.revoke_sessions",
		ResourceType: "user",
		ResourceID:   bob.ID,
	}); err != nil {
		t.Fatalf("RevokeAllUserSessionsAudited(bob): %v", err)
	}
	for name, h := range map[string]string{"bob1": bobHash1, "bob2": bobHash2} {
		if s, _, err := d.ValidateUserSessionByTokenHash(h); err != nil || s != nil {
			t.Fatalf("expected %s invalid after admin revoke, got %+v err=%v", name, s, err)
		}
	}
	if s, _, err := d.ValidateUserSessionByTokenHash(aliceHash3); err != nil || s == nil {
		t.Fatalf("expected alice3 to remain active after bob session revocation, got %+v err=%v", s, err)
	}

	// Readback via ListUserSessions must include saved revoked_reason values.
	aliceListed, err := d.ListUserSessions(alice.ID, 10)
	if err != nil {
		t.Fatalf("ListUserSessions(alice): %v", err)
	}
	aliceByID := make(map[string]UserSession, len(aliceListed))
	for _, s := range aliceListed {
		aliceByID[s.ID] = s
	}
	if s, ok := aliceByID[aliceSes1]; !ok || s.RevokedAt == nil || s.RevokedReason != "user_logout" {
		t.Fatalf("expected aliceSes1 revoked_reason=user_logout in ListUserSessions, got ok=%v sess=%+v", ok, s)
	}
	if s, ok := aliceByID[aliceSes2]; !ok || s.RevokedAt == nil || s.RevokedReason != "password_changed" {
		t.Fatalf("expected aliceSes2 revoked_reason=password_changed in ListUserSessions, got ok=%v sess=%+v", ok, s)
	}
	if s, ok := aliceByID[aliceSes3]; !ok || s.RevokedAt != nil || s.RevokedReason != "" {
		t.Fatalf("expected aliceSes3 active with empty revoked_reason in ListUserSessions, got ok=%v sess=%+v", ok, s)
	}

	bobListed, err := d.ListUserSessions(bob.ID, 10)
	if err != nil {
		t.Fatalf("ListUserSessions(bob): %v", err)
	}
	bobByID := make(map[string]UserSession, len(bobListed))
	for _, s := range bobListed {
		bobByID[s.ID] = s
	}
	for _, id := range []string{bobSes1, bobSes2} {
		if s, ok := bobByID[id]; !ok || s.RevokedAt == nil || s.RevokedReason != "admin_revoked" {
			t.Fatalf("expected %s revoked_reason=admin_revoked in ListUserSessions, got ok=%v sess=%+v", id, ok, s)
		}
	}
}

func TestAuthAuditEventPersistenceAndSyntheticSchema(t *testing.T) {
	d, _ := openIsolatedSessionTestDB(t)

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
	if createdAt, ok := payload["created_at"].(string); !ok || createdAt == "" {
		t.Fatalf("expected created_at timestamp in JSON payload: %s", string(raw))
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

func TestAuthAuditEventJSONIncludesZeroCreatedAt(t *testing.T) {
	ev := AuthAuditEvent{
		Event:     "session.created",
		Actor:     "admin",
		Subject:   "admin",
		SessionID: "ses-zero-created-at",
		SourceIP:  "127.0.0.1",
		Transport: "cookie_httponly",
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	got, ok := payload["created_at"].(string)
	if !ok || got != (time.Time{}).Format(time.RFC3339) {
		t.Fatalf("expected zero created_at %q in JSON payload, got %v (payload=%s)", (time.Time{}).Format(time.RFC3339), payload["created_at"], string(raw))
	}
}

func TestChangeUserPasswordAuditedRollbackOnRevokeFailure(t *testing.T) {
	d, _ := openIsolatedSessionTestDB(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	oldHash := "$2a$10$oldhashrollback000000000000000000000000000000000000000"
	newHash := "$2a$10$newhashrollback000000000000000000000000000000000000000"
	user, err := d.CreateUser("usr-tx-"+suffix, "txuser_"+suffix, "tx."+suffix+"@example.invalid", "TX User", RoleAdmin, oldHash, true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sessID1 := "test-tx-ses-1-" + suffix
	sessID2 := "test-tx-ses-2-" + suffix
	hash1 := sha256Hex("raw-tx-token-1-" + suffix)
	hash2 := sha256Hex("raw-tx-token-2-" + suffix)
	fnName := "fail_user_sessions_update_" + suffix
	trgName := "trg_fail_user_sessions_update_" + suffix

	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON user_sessions`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)
	})

	if _, err := d.CreateUserSessionWithTokenHash(sessID1, user.ID, hash1, time.Now().Add(time.Hour), "ua-1", "198.51.100.10"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(1): %v", err)
	}
	if _, err := d.CreateUserSessionWithTokenHash(sessID2, user.ID, hash2, time.Now().Add(time.Hour), "ua-2", "198.51.100.11"); err != nil {
		t.Fatalf("CreateUserSessionWithTokenHash(2): %v", err)
	}

	// Inject a failure during the UPDATE user_sessions statement (on the 2nd
	// session row) to verify the password update, token_version bump, session
	// revocations, and governance audit log all roll back together.
	if _, err := d.Exec(fmt.Sprintf(`
CREATE FUNCTION %s() RETURNS trigger AS $$
BEGIN
	IF NEW.id = '%s' AND NEW.revoked_reason = 'password_changed' THEN
		RAISE EXCEPTION 'simulated session revoke failure';
	END IF;
	RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON user_sessions
	FOR EACH ROW EXECUTE FUNCTION %s();`, fnName, sessID2, trgName, fnName)); err != nil {
		t.Fatalf("install failure trigger: %v", err)
	}

	revoked, err := d.ChangeUserPasswordAuditedReturningSessions(user.ID, newHash, "password_changed", GovernanceAuditLogInput{
		ActorID:      user.ID,
		ActorEmail:   user.Email,
		ActorRole:    user.Role,
		Action:       "user.change_password",
		ResourceType: "user",
		ResourceID:   user.ID,
	})
	if err == nil {
		t.Fatalf("expected ChangeUserPasswordAuditedReturningSessions to fail, got revoked=%+v", revoked)
	}

	// Password hash, token_version, and all session revocations must be rolled back.
	gotUser, err := d.GetUserByID(user.ID)
	if err != nil || gotUser == nil {
		t.Fatalf("GetUserByID after rollback: user=%+v err=%v", gotUser, err)
	}
	if gotUser.PasswordHash != oldHash || gotUser.TokenVersion != user.TokenVersion {
		t.Fatalf("user password/token_version not rolled back: got hash=%q ver=%d, want hash=%q ver=%d", gotUser.PasswordHash, gotUser.TokenVersion, oldHash, user.TokenVersion)
	}
	for name, tokenHash := range map[string]string{"session1": hash1, "session2": hash2} {
		sess, _, err := d.ValidateUserSessionByTokenHash(tokenHash)
		if err != nil {
			t.Fatalf("ValidateUserSessionByTokenHash(%s): %v", name, err)
		}
		if sess == nil {
			t.Fatalf("expected %s to remain active after transaction rollback", name)
		}
	}
}

func TestSchemaRepeatedMigrationPreservesAuthAndGuardTablesAndIndexes(t *testing.T) {
	_, dsn := openIsolatedSessionTestDB(t)

	// Re-apply schema.sql via a second Open to verify repeated migration is idempotent.
	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("second Open (repeated migration): %v", err)
	}
	t.Cleanup(func() { _ = d2.Close() })

	for _, table := range []string{
		"guard_audit_entries",
		"guard_attributions",
		"traffic_filter_presets",
		"proxy_rewrite_rules",
		"governance_audit_events",
		"users",
		"user_sessions",
		"governance_audit_logs",
		"auth_audit_events",
	} {
		var reg sql.NullString
		if err := d2.QueryRow(`SELECT to_regclass($1)::text`, table).Scan(&reg); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if !reg.Valid || reg.String == "" {
			t.Fatalf("expected table %q to exist after repeated migration", table)
		}
	}

	// Verify no duplicate legacy auth_sessions table is created.
	var dupReg sql.NullString
	if err := d2.QueryRow(`SELECT to_regclass('auth_sessions')::text`).Scan(&dupReg); err != nil {
		t.Fatalf("check auth_sessions absence: %v", err)
	}
	if dupReg.Valid && dupReg.String != "" {
		t.Fatalf("unexpected duplicate session table auth_sessions exists: %q", dupReg.String)
	}

	for _, idx := range []string{
		"idx_guard_audit_entries_task_id",
		"idx_traffic_filter_presets_order",
		"idx_proxy_rewrite_rules_scope",
		"idx_proxy_rewrite_rules_enabled",
		"idx_governance_audit_decided_at",
		"idx_governance_audit_resource",
		"idx_governance_audit_action",
		"idx_governance_audit_actor",
		"idx_user_sessions_user",
		"idx_user_sessions_expires",
		"uq_user_sessions_token_hash",
		"idx_user_sessions_token_hash_active",
		"idx_auth_audit_events_created_at",
		"idx_auth_audit_events_event",
	} {
		var exists bool
		if err := d2.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1)`, idx).Scan(&exists); err != nil {
			t.Fatalf("check index %s: %v", idx, err)
		}
		if !exists {
			t.Fatalf("expected index %q to exist after repeated migration", idx)
		}
	}
}
