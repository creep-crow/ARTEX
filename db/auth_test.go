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

func TestAuthSessionLifecycleAndRevocation(t *testing.T) {
	d, _ := openIsolatedSessionTestDB(t)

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

func TestUpdatePasswordAndRevokeAllSessionsRollbackOnRevokeFailure(t *testing.T) {
	d, _ := openIsolatedSessionTestDB(t)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	settingKey := "test.auth.password_hash." + suffix
	oldHash := "old-hash-" + suffix
	newHash := "new-hash-" + suffix
	sessID1 := "test-tx-ses-1-" + suffix
	sessID2 := "test-tx-ses-2-" + suffix
	hash1 := sha256Hex("raw-tx-token-1-" + suffix)
	hash2 := sha256Hex("raw-tx-token-2-" + suffix)
	fnName := "fail_auth_sessions_update_" + suffix
	trgName := "trg_fail_auth_sessions_update_" + suffix

	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON auth_sessions`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)
		_, _ = d.Exec(`DELETE FROM auth_sessions WHERE session_id IN ($1, $2)`, sessID1, sessID2)
		_, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, settingKey)
	})

	if err := d.SetSetting(settingKey, oldHash); err != nil {
		t.Fatalf("SetSetting(old): %v", err)
	}
	if _, err := d.CreateAuthSession(sessID1, hash1, "ARTEX", "198.51.100.10", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateAuthSession(1): %v", err)
	}
	if _, err := d.CreateAuthSession(sessID2, hash2, "ARTEX", "198.51.100.11", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateAuthSession(2): %v", err)
	}

	// Inject a failure during the UPDATE auth_sessions statement (on the 2nd
	// session row) to verify both the settings write and any partial session
	// update roll back together.
	if _, err := d.Exec(fmt.Sprintf(`
CREATE FUNCTION %s() RETURNS trigger AS $$
BEGIN
	IF NEW.session_id = '%s' AND NEW.revoked_reason = 'password_changed' THEN
		RAISE EXCEPTION 'simulated session revoke failure';
	END IF;
	RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON auth_sessions
	FOR EACH ROW EXECUTE FUNCTION %s();`, fnName, sessID2, trgName, fnName)); err != nil {
		t.Fatalf("install failure trigger: %v", err)
	}

	revoked, err := d.UpdatePasswordAndRevokeAllSessions(settingKey, newHash, "password_changed")
	if err == nil {
		t.Fatalf("expected UpdatePasswordAndRevokeAllSessions to fail, got revoked=%+v", revoked)
	}

	// Both the password hash update and all session revocations must be rolled back.
	gotHash, ok, err := d.GetSetting(settingKey)
	if err != nil || !ok {
		t.Fatalf("GetSetting after rollback: ok=%v err=%v", ok, err)
	}
	if gotHash != oldHash {
		t.Fatalf("password setting was not rolled back: got %q, want %q", gotHash, oldHash)
	}
	for name, tokenHash := range map[string]string{"session1": hash1, "session2": hash2} {
		sess, err := d.ValidateAuthSession(tokenHash)
		if err != nil {
			t.Fatalf("ValidateAuthSession(%s): %v", name, err)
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
		"auth_sessions",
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

	for _, idx := range []string{
		"idx_guard_audit_entries_task_id",
		"idx_traffic_filter_presets_order",
		"idx_proxy_rewrite_rules_scope",
		"idx_proxy_rewrite_rules_enabled",
		"idx_governance_audit_decided_at",
		"idx_governance_audit_resource",
		"idx_governance_audit_action",
		"idx_governance_audit_actor",
		"idx_auth_sessions_active",
		"idx_auth_sessions_subject_active",
		"idx_auth_sessions_expires_at",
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
