package db

import (
	"errors"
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
