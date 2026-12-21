package db

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func openUserTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func cleanAuthTables(t *testing.T, d *DB) {
	t.Helper()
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
