package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

const isolatedAuthTestDSNEnv = "ARTEX_TEST_PG_DSN"

var isolatedAuthSchemaSeq atomic.Uint64

// isolatedAuthTestDSN returns the explicitly configured disposable test DSN.
// It intentionally never falls back to ARTEX_PG_DSN or the application config
// file so destructive auth tests cannot wipe accounts in an existing database.
func isolatedAuthTestDSN() (string, error) {
	dsn := strings.TrimSpace(os.Getenv(isolatedAuthTestDSNEnv))
	if dsn == "" {
		return "", fmt.Errorf("%s is not set", isolatedAuthTestDSNEnv)
	}
	return dsn, nil
}

func withSearchPath(baseDSN, schema string) (string, error) {
	u, err := url.Parse(baseDSN)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func openIsolatedAuthTestDB(t *testing.T) (isolated *DB, baseDSN string, schema string) {
	t.Helper()
	var err error
	baseDSN, err = isolatedAuthTestDSN()
	if err != nil {
		t.Skipf("skipping destructive auth test (%v): set %s to a disposable PostgreSQL database", err, isolatedAuthTestDSNEnv)
	}

	adminConn, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("isolated test postgres open failed (%v)", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Skipf("isolated test postgres unavailable (%v)", err)
	}

	schema = fmt.Sprintf("artex_auth_test_%d_%d", time.Now().UnixNano(), isolatedAuthSchemaSeq.Add(1))
	if _, err := adminConn.Exec(`CREATE SCHEMA ` + schema); err != nil {
		_ = adminConn.Close()
		t.Fatalf("create isolated schema %s: %v", schema, err)
	}
	// Registered first so it runs LAST (after isolated.Close()).
	t.Cleanup(func() {
		if _, err := adminConn.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop isolated schema %s: %v", schema, err)
		}
		_ = adminConn.Close()
	})

	isolatedDSN, err := withSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatalf("build isolated DSN: %v", err)
	}
	isolated, err = Open(isolatedDSN)
	if err != nil {
		t.Fatalf("open isolated auth test DB (schema %s): %v", schema, err)
	}
	t.Cleanup(func() { _ = isolated.Close() })

	var curSchema string
	if err := isolated.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("check current_schema: %v", err)
	}
	if curSchema != schema {
		t.Fatalf("isolated auth DB current_schema=%q, want %q", curSchema, schema)
	}
	return isolated, baseDSN, schema
}

func openUserTestDB(t *testing.T) *DB {
	t.Helper()
	d, _, _ := openIsolatedAuthTestDB(t)
	return d
}

func cleanAuthTables(t *testing.T, d *DB) {
	t.Helper()
	var curSchema string
	if err := d.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("verify isolated schema before cleanup: %v", err)
	}
	if curSchema == "" || curSchema == "public" {
		t.Fatalf("refusing to run destructive auth cleanup in non-isolated schema %q", curSchema)
	}
	_, _ = d.Exec(`DELETE FROM user_sessions`)
	_, _ = d.Exec(`DELETE FROM users`)
	_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, legacyAuthPassKey)
}

func TestBootstrapAndLegacyMigration(t *testing.T) {
	d := openUserTestDB(t)
	cleanAuthTables(t, d)
	t.Cleanup(func() { cleanAuthTables(t, d) })

	// 1. Fresh state
	initd, needsMig, err := d.AuthInitState()
	if err != nil {
		t.Fatalf("AuthInitState: %v", err)
	}
	if initd || needsMig {
		t.Fatalf("fresh AuthInitState=(%v,%v), want (false,false)", initd, needsMig)
	}

	// 2. Simulate legacy installation with auth.password_hash
	legacyHash, err := bcrypt.GenerateFromPassword([]byte("legacy-secret-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(legacyAuthPassKey, string(legacyHash)); err != nil {
		t.Fatal(err)
	}

	initd, needsMig, err = d.AuthInitState()
	if err != nil {
		t.Fatalf("AuthInitState(legacy): %v", err)
	}
	if initd || !needsMig {
		t.Fatalf("legacy AuthInitState=(%v,%v), want (false,true)", initd, needsMig)
	}

	// Fresh bootstrap must fail closed when legacy hash exists
	if _, err := d.BootstrapInitialAdmin("", "alice", "alice@example.invalid", "Alice", string(legacyHash)); !errors.Is(err, ErrLegacyMigrationReq) {
		t.Fatalf("BootstrapInitialAdmin with legacy hash = %v, want ErrLegacyMigrationReq", err)
	}

	// Wrong legacy password must fail
	if _, err := d.MigrateLegacyAdmin("", "admin1", "admin1@example.invalid", "Admin One", "wrong-pass", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("MigrateLegacyAdmin wrong password = %v, want ErrInvalidCredentials", err)
	}

	// Correct legacy password migrates cleanly without overwriting password hash
	migrated, err := d.MigrateLegacyAdmin("", "admin1", "admin1@example.invalid", "Admin One", "legacy-secret-123", "")
	if err != nil {
		t.Fatalf("MigrateLegacyAdmin: %v", err)
	}
	if migrated.Role != RoleAdmin || migrated.PasswordHash != string(legacyHash) {
		t.Fatalf("migrated user role=%s hashPreserved=%v", migrated.Role, migrated.PasswordHash == string(legacyHash))
	}

	// Legacy setting must be removed and state initialized
	if v, ok, _ := d.GetSetting(legacyAuthPassKey); ok || v != "" {
		t.Fatalf("legacy auth.password_hash still present after migration: ok=%v val=%q", ok, v)
	}
	initd, needsMig, err = d.AuthInitState()
	if err != nil || !initd || needsMig {
		t.Fatalf("post-migration AuthInitState=(%v,%v,%v), want (true,false,nil)", initd, needsMig, err)
	}

	// Repeat migration must fail
	if _, err := d.MigrateLegacyAdmin("", "admin2", "admin2@example.invalid", "Admin Two", "legacy-secret-123", ""); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("repeat MigrateLegacyAdmin = %v, want ErrAlreadyInitialized", err)
	}
}

func TestLastAdminProtectionAndSessionRevocation(t *testing.T) {
	d := openUserTestDB(t)
	cleanAuthTables(t, d)
	t.Cleanup(func() { cleanAuthTables(t, d) })

	hash, _ := bcrypt.GenerateFromPassword([]byte("admin-pass-1234"), bcrypt.MinCost)
	admin1, err := d.BootstrapInitialAdmin("usr-admin-1", "admin1", "admin1@example.invalid", "Admin 1", string(hash))
	if err != nil {
		t.Fatalf("BootstrapInitialAdmin: %v", err)
	}

	// Cannot demote, deactivate, or delete the only active admin
	opRole := RoleOperator
	if _, err := d.UpdateUser(admin1.ID, UserUpdate{Role: &opRole}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin = %v, want ErrLastAdmin", err)
	}
	inactive := false
	if _, err := d.UpdateUser(admin1.ID, UserUpdate{IsActive: &inactive}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("deactivate last admin = %v, want ErrLastAdmin", err)
	}
	if err := d.DeleteUser(admin1.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("delete last admin = %v, want ErrLastAdmin", err)
	}

	// Add a second active admin; now demoting/deactivating admin1 succeeds and revokes sessions
	admin2, err := d.CreateUser("usr-admin-2", "admin2", "admin2@example.invalid", "Admin 2", RoleAdmin, string(hash), true)
	if err != nil {
		t.Fatalf("CreateUser admin2: %v", err)
	}
	if _, err := d.CreateUserSession("ses-1", admin1.ID, time.Now().UTC().Add(time.Hour), "ua", "127.0.0.1"); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if s, err := d.GetActiveSession("ses-1", admin1.ID); err != nil || s == nil {
		t.Fatalf("expected active session before deactivation, got s=%v err=%v", s, err)
	}

	updated, err := d.UpdateUser(admin1.ID, UserUpdate{IsActive: &inactive})
	if err != nil {
		t.Fatalf("deactivate admin1 with admin2 present: %v", err)
	}
	if updated.IsActive || updated.TokenVersion <= admin1.TokenVersion {
		t.Fatalf("expected inactive + bumped token_version, got active=%v ver=%d", updated.IsActive, updated.TokenVersion)
	}
	if s, err := d.GetActiveSession("ses-1", admin1.ID); err != nil || s != nil {
		t.Fatalf("expected revoked session after deactivation, got s=%v err=%v", s, err)
	}

	// admin2 is now the last active admin -> protected
	if err := d.DeleteUser(admin2.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("delete remaining active admin2 = %v, want ErrLastAdmin", err)
	}
}

func TestGovernanceAuditLogsTableIsAppendOnly(t *testing.T) {
	d := openUserTestDB(t)
	tag := fmt.Sprintf("gov-log-append-only-%d", time.Now().UnixNano())

	if err := d.RecordGovernanceAudit(
		"usr-auditor-"+tag,
		"auditor."+tag+"@example.invalid",
		RoleAdmin,
		"user.update",
		"user",
		"usr-target-"+tag,
		map[string]any{"tag": tag},
	); err != nil {
		t.Fatalf("RecordGovernanceAudit: %v", err)
	}

	var id int64
	if err := d.QueryRow(
		`SELECT id FROM governance_audit_logs WHERE resource_id=$1 ORDER BY id DESC LIMIT 1`,
		"usr-target-"+tag,
	).Scan(&id); err != nil {
		t.Fatalf("lookup inserted audit log: %v", err)
	}

	if _, err := d.Exec(`UPDATE governance_audit_logs SET action='tampered' WHERE id=$1`, id); err == nil {
		t.Fatal("expected UPDATE on governance_audit_logs to fail via append-only trigger")
	}
	if _, err := d.Exec(`DELETE FROM governance_audit_logs WHERE id=$1`, id); err == nil {
		t.Fatal("expected DELETE on governance_audit_logs to fail via append-only trigger")
	}

	var action, actorEmail string
	if err := d.QueryRow(
		`SELECT action, actor_email FROM governance_audit_logs WHERE id=$1`,
		id,
	).Scan(&action, &actorEmail); err != nil {
		t.Fatalf("audit row should remain intact after blocked mutations: %v", err)
	}
	if action != "user.update" || actorEmail != "auditor."+tag+"@example.invalid" {
		t.Fatalf("unexpected audit row after blocked mutations: action=%q actorEmail=%q", action, actorEmail)
	}
}

func TestUserManagementAuditFailClosedRollback(t *testing.T) {
	d := openUserTestDB(t)
	cleanAuthTables(t, d)
	t.Cleanup(func() {
		d.SetGovernanceAuditLogWriteHook(nil)
		cleanAuthTables(t, d)
	})

	hash, err := bcrypt.GenerateFromPassword([]byte("admin-pass-1234"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := d.BootstrapInitialAdmin("usr-admin-rb", "admin.rb", "admin.rb@example.invalid", "Admin RB", string(hash))
	if err != nil {
		t.Fatalf("BootstrapInitialAdmin: %v", err)
	}
	target, err := d.CreateUser("usr-target-rb", "target.rb", "target.rb@example.invalid", "Target RB", RoleReviewer, string(hash), true)
	if err != nil {
		t.Fatalf("CreateUser target: %v", err)
	}
	if _, err := d.CreateUserSession("ses-target-rb", target.ID, time.Now().UTC().Add(time.Hour), "ua", "127.0.0.1"); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}

	boom := errors.New("simulated governance_audit_logs write failure")
	d.SetGovernanceAuditLogWriteHook(func(_ *sql.Tx, _ GovernanceAuditLogInput) error {
		return boom
	})

	audit := GovernanceAuditLogInput{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		ActorRole:  admin.Role,
	}

	// 1. CreateUserAudited must roll back user insert on audit failure.
	if _, err := d.CreateUserAudited("usr-rollback-new", "rollback.new", "rollback.new@example.invalid", "Rollback New", RoleOperator, string(hash), true, audit); !errors.Is(err, boom) {
		t.Fatalf("CreateUserAudited err = %v, want %v", err, boom)
	}
	if got, err := d.GetUserByID("usr-rollback-new"); err != nil || got != nil {
		t.Fatalf("expected rolled-back created user to be absent, got=%+v err=%v", got, err)
	}

	// 2. UpdateUserAudited (role change + deactivation) must roll back user fields, token_version, and session revocation.
	opRole := RoleOperator
	inactive := false
	if _, err := d.UpdateUserAudited(target.ID, UserUpdate{Role: &opRole, IsActive: &inactive}, audit); !errors.Is(err, boom) {
		t.Fatalf("UpdateUserAudited err = %v, want %v", err, boom)
	}
	persisted, err := d.GetUserByID(target.ID)
	if err != nil || persisted == nil {
		t.Fatalf("GetUserByID after failed update: persisted=%+v err=%v", persisted, err)
	}
	if persisted.Role != RoleReviewer || !persisted.IsActive || persisted.TokenVersion != target.TokenVersion {
		t.Fatalf("expected update rollback, got role=%s active=%v ver=%d (want reviewer/true/%d)",
			persisted.Role, persisted.IsActive, persisted.TokenVersion, target.TokenVersion)
	}
	if sess, err := d.GetActiveSession("ses-target-rb", target.ID); err != nil || sess == nil {
		t.Fatalf("expected session to remain active after failed UpdateUserAudited, got sess=%+v err=%v", sess, err)
	}

	// 3. DeleteUserAudited must roll back deletion on audit failure.
	if err := d.DeleteUserAudited(target.ID, audit); !errors.Is(err, boom) {
		t.Fatalf("DeleteUserAudited err = %v, want %v", err, boom)
	}
	if got, err := d.GetUserByID(target.ID); err != nil || got == nil {
		t.Fatalf("expected user to remain present after failed DeleteUserAudited, got=%+v err=%v", got, err)
	}

	// 4. RevokeAllUserSessionsAudited must roll back token_version and session revocation.
	if err := d.RevokeAllUserSessionsAudited(target.ID, audit); !errors.Is(err, boom) {
		t.Fatalf("RevokeAllUserSessionsAudited err = %v, want %v", err, boom)
	}
	persisted, _ = d.GetUserByID(target.ID)
	if persisted.TokenVersion != target.TokenVersion {
		t.Fatalf("expected token_version unchanged after failed revoke, got %d want %d", persisted.TokenVersion, target.TokenVersion)
	}
	if sess, err := d.GetActiveSession("ses-target-rb", target.ID); err != nil || sess == nil {
		t.Fatalf("expected session to remain active after failed RevokeAllUserSessionsAudited, got sess=%+v err=%v", sess, err)
	}

	// 5. ChangeUserPasswordAudited must roll back password_hash, token_version, and session revocation.
	newHash, _ := bcrypt.GenerateFromPassword([]byte("brand-new-pass-999"), bcrypt.MinCost)
	if err := d.ChangeUserPasswordAudited(target.ID, string(newHash), audit); !errors.Is(err, boom) {
		t.Fatalf("ChangeUserPasswordAudited err = %v, want %v", err, boom)
	}
	persisted, _ = d.GetUserByID(target.ID)
	if persisted.PasswordHash != string(hash) || persisted.TokenVersion != target.TokenVersion {
		t.Fatalf("expected password_hash and token_version unchanged after failed ChangeUserPasswordAudited")
	}
	if sess, err := d.GetActiveSession("ses-target-rb", target.ID); err != nil || sess == nil {
		t.Fatalf("expected session to remain active after failed ChangeUserPasswordAudited, got sess=%+v err=%v", sess, err)
	}

	// 6. Clearing the hook allows audited update and delete to commit atomically with governance_audit_logs entries.
	d.SetGovernanceAuditLogWriteHook(nil)
	updated, err := d.UpdateUserAudited(target.ID, UserUpdate{Role: &opRole}, audit)
	if err != nil {
		t.Fatalf("UpdateUserAudited after clearing hook: %v", err)
	}
	if updated.Role != RoleOperator {
		t.Fatalf("updated role = %s, want operator", updated.Role)
	}
	if err := d.DeleteUserAudited(target.ID, audit); err != nil {
		t.Fatalf("DeleteUserAudited after clearing hook: %v", err)
	}
	var auditCount int
	if err := d.QueryRow(
		`SELECT COUNT(*) FROM governance_audit_logs WHERE actor_id=$1 AND resource_id=$2 AND action IN ('user.update','user.delete')`,
		admin.ID, target.ID,
	).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 2 {
		t.Fatalf("expected 2 committed audit logs (user.update + user.delete), got %d", auditCount)
	}
}

func TestIsolatedAuthTestDBRequiresExplicitDSN(t *testing.T) {
	t.Setenv(isolatedAuthTestDSNEnv, "")
	t.Setenv("ARTEX_PG_DSN", "postgres://app:secret@127.0.0.1:5432/app_db?sslmode=disable")
	if dsn, err := isolatedAuthTestDSN(); err == nil || dsn != "" {
		t.Fatalf("isolatedAuthTestDSN() = (%q, %v), want empty DSN and non-nil error when %s is unset", dsn, err, isolatedAuthTestDSNEnv)
	}
}

func TestIsolatedAuthTestDBPreservesUnrelatedRecords(t *testing.T) {
	baseDSN, err := isolatedAuthTestDSN()
	if err != nil {
		t.Skipf("skipping isolated preservation test (%v)", err)
	}
	outer, err := Open(baseDSN)
	if err != nil {
		t.Skipf("isolated test postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = outer.Close() })

	tag := fmt.Sprintf("sentinel-%d", time.Now().UnixNano())
	sentinelUserID := "usr-" + tag
	sentinelSessID := "ses-" + tag
	hash, err := bcrypt.GenerateFromPassword([]byte("sentinel-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := outer.CreateUser(sentinelUserID, "sentinel_"+tag, tag+"@example.invalid", "Sentinel User", RoleAdmin, string(hash), true); err != nil {
		t.Fatalf("seed unrelated sentinel user in base schema: %v", err)
	}
	if _, err := outer.CreateUserSession(sentinelSessID, sentinelUserID, time.Now().UTC().Add(time.Hour), "ua", "127.0.0.1"); err != nil {
		t.Fatalf("seed unrelated sentinel session in base schema: %v", err)
	}
	prevLegacyVal, hadLegacyVal, err := outer.GetSetting(legacyAuthPassKey)
	if err != nil {
		t.Fatalf("read base legacy setting: %v", err)
	}
	sentinelSettingVal := "sentinel-setting-" + tag
	if !hadLegacyVal {
		if err := outer.SetSetting(legacyAuthPassKey, sentinelSettingVal); err != nil {
			t.Fatalf("seed unrelated legacy setting in base schema: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = outer.Exec(`DELETE FROM user_sessions WHERE id=$1`, sentinelSessID)
		_, _ = outer.Exec(`DELETE FROM users WHERE id=$1`, sentinelUserID)
		if hadLegacyVal {
			_ = outer.SetSetting(legacyAuthPassKey, prevLegacyVal)
		} else {
			_, _ = outer.Exec(`DELETE FROM settings WHERE key=$1 AND value=$2`, legacyAuthPassKey, sentinelSettingVal)
		}
	})

	// Run destructive auth cleanup + bootstrap + cleanup inside an isolated schema.
	isolated, _, _ := openIsolatedAuthTestDB(t)
	cleanAuthTables(t, isolated)
	if _, err := isolated.BootstrapInitialAdmin("usr-iso-"+tag, "iso_"+tag, "iso."+tag+"@example.invalid", "Iso Admin", string(hash)); err != nil {
		t.Fatalf("BootstrapInitialAdmin in isolated schema: %v", err)
	}
	cleanAuthTables(t, isolated)

	// Unrelated records pre-populated in the outer schema must remain untouched.
	gotUser, err := outer.GetUserByID(sentinelUserID)
	if err != nil || gotUser == nil {
		t.Fatalf("unrelated sentinel user in base schema was altered/deleted: user=%+v err=%v", gotUser, err)
	}
	gotSess, err := outer.GetActiveSession(sentinelSessID, sentinelUserID)
	if err != nil || gotSess == nil {
		t.Fatalf("unrelated sentinel session in base schema was altered/deleted: sess=%+v err=%v", gotSess, err)
	}
	wantSetting := sentinelSettingVal
	if hadLegacyVal {
		wantSetting = prevLegacyVal
	}
	gotSetting, ok, err := outer.GetSetting(legacyAuthPassKey)
	if err != nil || !ok || gotSetting != wantSetting {
		t.Fatalf("unrelated base setting %q changed: got=(%q, ok=%v, err=%v), want %q", legacyAuthPassKey, gotSetting, ok, err, wantSetting)
	}
}

func TestMigrateLegacyAdminPreservesReadError(t *testing.T) {
	d := openUserTestDB(t)
	cleanAuthTables(t, d)

	// 1. Missing auth.password_hash row -> ErrMigrationNotNeeded.
	if _, err := d.MigrateLegacyAdmin("", "admin1", "admin1@example.invalid", "Admin 1", "any-pass", ""); !errors.Is(err, ErrMigrationNotNeeded) {
		t.Fatalf("MigrateLegacyAdmin with missing setting = %v, want ErrMigrationNotNeeded", err)
	}

	// 2. Whitespace-only auth.password_hash value -> ErrMigrationNotNeeded.
	if err := d.SetSetting(legacyAuthPassKey, "   "); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MigrateLegacyAdmin("", "admin1", "admin1@example.invalid", "Admin 1", "any-pass", ""); !errors.Is(err, ErrMigrationNotNeeded) {
		t.Fatalf("MigrateLegacyAdmin with blank setting = %v, want ErrMigrationNotNeeded", err)
	}

	// 3. Simulated DB read failure on settings table -> must surface underlying DB error, NOT ErrMigrationNotNeeded.
	if _, err := d.Exec(`DROP TABLE settings`); err != nil {
		t.Fatalf("drop isolated settings table to simulate read error: %v", err)
	}
	_, err := d.MigrateLegacyAdmin("", "admin1", "admin1@example.invalid", "Admin 1", "any-pass", "")
	if err == nil {
		t.Fatal("expected database read error from MigrateLegacyAdmin, got nil")
	}
	if errors.Is(err, ErrMigrationNotNeeded) {
		t.Fatalf("MigrateLegacyAdmin masked database read failure as ErrMigrationNotNeeded: %v", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Fatalf("expected PostgreSQL undefined_table (42P01) error, got %T: %v", err, err)
	}
}

func TestMarshalAuditDetailRedactsSecretsAndPreservesStructure(t *testing.T) {
	raw, err := marshalAuditDetail(map[string]any{
		"decision":      "allowed",
		"rationale":     "approved with Bearer PRIVATE_SAMPLE_TOKEN_0001 for SYNTH-AUDIT-8101",
		"justification": "verified api_key=SYNTHETIC_PRIVATE_PLACEHOLDER on SYNTH-AUDIT-8101",
		"headers": map[string]any{
			"Cookie":    []string{"synthetic_session=REVIEW_SYNTH_1"},
			"X-Api-Key": []string{"REVIEW_SYNTH_2"},
			"Accept":    []string{"application/json"},
		},
		"input_tokens": 42,
	})
	if err != nil {
		t.Fatalf("marshalAuditDetail: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("marshalAuditDetail returned invalid JSON: %s", string(raw))
	}
	got := string(raw)
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER", "REVIEW_SYNTH_1", "REVIEW_SYNTH_2"} {
		if strings.Contains(got, secret) {
			t.Errorf("marshalAuditDetail leaked secret %q in %s", secret, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("expected [REDACTED] placeholder in %s", got)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if parsed["decision"] != "allowed" {
		t.Errorf("decision = %v, want allowed", parsed["decision"])
	}
	if !strings.Contains(fmt.Sprint(parsed["rationale"]), "SYNTH-AUDIT-8101") || !strings.Contains(fmt.Sprint(parsed["justification"]), "SYNTH-AUDIT-8101") {
		t.Errorf("expected non-secret rationale/justification context preserved, got %+v", parsed)
	}
}

func TestRecordGovernanceAuditRedactsDetailBeforeAppend(t *testing.T) {
	d := openUserTestDB(t)
	tag := fmt.Sprintf("gov-log-redact-%d", time.Now().UnixNano())
	actorID := "usr-reviewer-" + tag
	actorEmail := "reviewer." + tag + "@example.invalid"

	if err := d.RecordGovernanceAudit(
		actorID,
		actorEmail,
		RoleReviewer,
		"approval.allowed",
		"intercept_pending",
		"pending-"+tag,
		map[string]any{
			"decision":      "allowed",
			"rationale":     "SYNTH-AUDIT-8102 Bearer PRIVATE_SAMPLE_TOKEN_0001",
			"justification": "SYNTH-AUDIT-8102 api_key=SYNTHETIC_PRIVATE_PLACEHOLDER",
		},
	); err != nil {
		t.Fatalf("RecordGovernanceAudit: %v", err)
	}

	var storedActorID, storedActorEmail, storedActorRole string
	var storedDetail []byte
	if err := d.QueryRow(
		`SELECT actor_id, actor_email, actor_role, detail FROM governance_audit_logs WHERE resource_id=$1 ORDER BY id DESC LIMIT 1`,
		"pending-"+tag,
	).Scan(&storedActorID, &storedActorEmail, &storedActorRole, &storedDetail); err != nil {
		t.Fatalf("query stored audit log: %v", err)
	}
	if storedActorID != actorID || storedActorEmail != actorEmail || storedActorRole != RoleReviewer {
		t.Fatalf("actor attribution altered: got (%q, %q, %q), want (%q, %q, %q)",
			storedActorID, storedActorEmail, storedActorRole, actorID, actorEmail, RoleReviewer)
	}
	if !json.Valid(storedDetail) {
		t.Fatalf("stored detail is invalid JSON: %s", string(storedDetail))
	}
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER"} {
		if strings.Contains(string(storedDetail), secret) {
			t.Errorf("stored governance_audit_logs.detail leaked %q: %s", secret, string(storedDetail))
		}
	}
	if !strings.Contains(string(storedDetail), "[REDACTED]") || !strings.Contains(string(storedDetail), "SYNTH-AUDIT-8102") {
		t.Errorf("unexpected stored detail: %s", string(storedDetail))
	}
}
