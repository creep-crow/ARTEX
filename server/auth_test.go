package server

import (
	"bytes"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

// GetSetting 对"键不存在"和"读取出错"的返回值只差一个 error：两种情况 value 都是
// 空串。密码相关的 handler 一旦把 error 当成"还没设置密码"，就会在数据库抖动期间
// 敞开初始化入口——authInit 会放行一个未认证请求去覆盖已有的管理员密码，
// authStatus 则会把前端直接送到 /setup 去照着做这件事。
//
// 这两个测试把 handler 的连接池关掉来制造读取失败，断言两处都 fail closed。
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 关掉池子，让后续 GetSetting 返回 error 而不是 sql.ErrNoRows。
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func assertWorkspaceDoesNotExposeLegacyJWTKey(t *testing.T, dataDir string) {
	t.Helper()
	s := &Server{
		m: &Manager{dir: dataDir},
	}
	tok := testAdminToken(t, s)
	handler := s.Handler()
	auth := "Bearer " + tok

	rec := doWSRequest(t, handler, auth, http.MethodGet, "/api/workspace/list?path=", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("workspace list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal workspace list: %v", err)
	}
	for _, entry := range listResp.Entries {
		if entry.Name == legacyJWTKeyFilename {
			t.Fatalf("workspace list must not expose %s, got entries=%+v", legacyJWTKeyFilename, listResp.Entries)
		}
	}

	readRec := doWSRequest(t, handler, auth, http.MethodGet, "/api/workspace/read?path="+legacyJWTKeyFilename, nil, "")
	if readRec.Code != http.StatusNotFound {
		t.Fatalf("workspace read %s status=%d, want 404 (body=%s)", legacyJWTKeyFilename, readRec.Code, readRec.Body.String())
	}

	dlRec := doWSRequest(t, handler, auth, http.MethodGet, "/api/workspace/download?path="+legacyJWTKeyFilename, nil, "")
	if dlRec.Code != http.StatusNotFound {
		t.Fatalf("workspace download %s status=%d, want 404 (body=%s)", legacyJWTKeyFilename, dlRec.Code, dlRec.Body.String())
	}
}

func TestMigrateLegacyJWTKeyLegacyUpgrade(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
	origKey := "0123456789abcdef0123456789abcdef\n"
	if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := MigrateLegacyJWTKey(keyDir, dataDir); err != nil {
		t.Fatalf("MigrateLegacyJWTKey() error = %v", err)
	}

	migratedPath := filepath.Join(keyDir, legacyJWTKeyFilename)
	got, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatalf("read migrated key: %v", err)
	}
	if string(got) != origKey {
		t.Fatalf("migrated key = %q, want %q", string(got), origKey)
	}
	info, err := os.Stat(migratedPath)
	if err != nil {
		t.Fatalf("stat migrated key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("migrated key mode = %04o, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy key %s to be removed from workspace, stat err=%v", legacyPath, err)
	}
	assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDir)
}

func TestMigrateLegacyJWTKeyTargetExists(t *testing.T) {
	t.Run("both_exist_quarantines_without_overwriting", func(t *testing.T) {
		keyDir := t.TempDir()
		dataDir := t.TempDir()
		targetPath := filepath.Join(keyDir, legacyJWTKeyFilename)
		existingKey := "existing-app-dir-key-0123456789abcdef"
		if err := os.WriteFile(targetPath, []byte(existingKey), 0o600); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		workspaceKey := "legacy-workspace-key-fedcba9876543210"
		if err := os.WriteFile(legacyPath, []byte(workspaceKey), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(keyDir, dataDir); err != nil {
			t.Fatalf("MigrateLegacyJWTKey() error = %v", err)
		}

		gotTarget, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("read existing target key: %v", err)
		}
		if string(gotTarget) != existingKey {
			t.Fatalf("existing target key overwritten: got %q, want %q", string(gotTarget), existingKey)
		}
		quarantinePath := filepath.Join(keyDir, legacyJWTKeyFilename+".legacy")
		gotQuarantine, err := os.ReadFile(quarantinePath)
		if err != nil {
			t.Fatalf("read quarantined legacy key: %v", err)
		}
		if string(gotQuarantine) != workspaceKey {
			t.Fatalf("quarantined key = %q, want %q", string(gotQuarantine), workspaceKey)
		}
		info, err := os.Stat(quarantinePath)
		if err != nil {
			t.Fatalf("stat quarantined key: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("quarantined key mode = %04o, want 0600", info.Mode().Perm())
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy key %s to be removed from workspace, stat err=%v", legacyPath, err)
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDir)

		// A subsequent leftover file must not overwrite jwt.key or jwt.key.legacy either.
		secondWorkspaceKey := "second-legacy-workspace-key-11223344"
		if err := os.WriteFile(legacyPath, []byte(secondWorkspaceKey), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyJWTKey(keyDir, dataDir); err != nil {
			t.Fatalf("second MigrateLegacyJWTKey() error = %v", err)
		}
		secondQuarantine := filepath.Join(keyDir, legacyJWTKeyFilename+".legacy.1")
		gotSecond, err := os.ReadFile(secondQuarantine)
		if err != nil {
			t.Fatalf("read second quarantined key: %v", err)
		}
		if string(gotSecond) != secondWorkspaceKey {
			t.Fatalf("second quarantined key = %q, want %q", string(gotSecond), secondWorkspaceKey)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected second legacy key %s to be removed from workspace", legacyPath)
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDir)
	})

	t.Run("only_target_exists_noop", func(t *testing.T) {
		keyDir := t.TempDir()
		dataDir := t.TempDir()
		targetPath := filepath.Join(keyDir, legacyJWTKeyFilename)
		existingKey := "existing-app-dir-key-0123456789abcdef"
		if err := os.WriteFile(targetPath, []byte(existingKey), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(keyDir, dataDir); err != nil {
			t.Fatalf("MigrateLegacyJWTKey() error = %v", err)
		}

		gotTarget, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("read existing target key: %v", err)
		}
		if string(gotTarget) != existingKey {
			t.Fatalf("existing target key modified: got %q, want %q", string(gotTarget), existingKey)
		}
		if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename+".legacy")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not create quarantine file when workspace has no legacy key")
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDir)
	})
}

func TestMigrateLegacyJWTKeyFreshInstall(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()

	if err := MigrateLegacyJWTKey(keyDir, dataDir); err != nil {
		t.Fatalf("MigrateLegacyJWTKey() error = %v", err)
	}

	if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh install must not generate %s", filepath.Join(keyDir, legacyJWTKeyFilename))
	}
	if _, err := os.Stat(filepath.Join(dataDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh install must not create %s", filepath.Join(dataDir, legacyJWTKeyFilename))
	}
	assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDir)
}

func TestMigrateLegacyJWTKeyFailsClosed(t *testing.T) {
	t.Run("unreadable_legacy_key", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 permission enforcement requires non-root POSIX environment")
		}
		keyDir := t.TempDir()
		dataDir := t.TempDir()
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(legacyPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(legacyPath, 0o600) })

		if err := MigrateLegacyJWTKey(keyDir, dataDir); err == nil {
			t.Fatalf("expected error when legacy %s is unreadable, got nil", legacyPath)
		}
		if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not create target key when legacy key is unreadable")
		}
	})

	t.Run("symlink_legacy_key", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires POSIX environment")
		}
		keyDir := t.TempDir()
		dataDir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(outside, []byte("outside-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.Symlink(outside, legacyPath); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(keyDir, dataDir); err == nil {
			t.Fatalf("expected error for symlink %s, got nil", legacyPath)
		}
		if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not copy symlink target into keyDir")
		}
	})

	t.Run("readonly_data_dir_rolls_back_copy", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("directory permission enforcement requires non-root POSIX environment")
		}
		keyDir := t.TempDir()
		dataDir := t.TempDir()
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dataDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })

		if err := MigrateLegacyJWTKey(keyDir, dataDir); err == nil {
			t.Fatalf("expected error when legacy %s cannot be removed from read-only dataDir", legacyPath)
		}
		if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected target copy %s to be rolled back when removing legacy file fails", filepath.Join(keyDir, legacyJWTKeyFilename))
		}
	})
}

func TestMigrateLegacyJWTKeyRejectsExposedTargetDirs(t *testing.T) {
	const origKey = "legacy-secret-must-stay-intact-0123456789abcdef\n"

	assertPreserved := func(t *testing.T, legacyPath, keyDir string) {
		t.Helper()
		got, err := os.ReadFile(legacyPath)
		if err != nil {
			t.Fatalf("expected source legacy key %s to be preserved, read err=%v", legacyPath, err)
		}
		if string(got) != origKey {
			t.Fatalf("source legacy key modified: got %q, want %q", string(got), origKey)
		}
		if _, err := os.Stat(filepath.Join(keyDir, legacyJWTKeyFilename+".legacy")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not create quarantine file in exposed target dir %s", keyDir)
		}
	}

	t.Run("same_directory", func(t *testing.T) {
		dir := t.TempDir()
		legacyPath := filepath.Join(dir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(dir, dir)
		if err == nil {
			t.Fatalf("expected error when keyDir equals dataDir (%s), got nil", dir)
		}
		assertPreserved(t, legacyPath, dir)
	})

	t.Run("nested_directory", func(t *testing.T) {
		dataDir := t.TempDir()
		nestedKeyDir := filepath.Join(dataDir, "keys")
		if err := os.MkdirAll(nestedKeyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(nestedKeyDir, dataDir)
		if err == nil {
			t.Fatalf("expected error when keyDir (%s) is nested inside dataDir (%s), got nil", nestedKeyDir, dataDir)
		}
		assertPreserved(t, legacyPath, nestedKeyDir)
		if _, err := os.Stat(filepath.Join(nestedKeyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not write migrated key into nested workspace dir %s", nestedKeyDir)
		}
	})

	t.Run("nested_nonexistent_directory", func(t *testing.T) {
		dataDir := t.TempDir()
		nestedKeyDir := filepath.Join(dataDir, "sub", "keys")
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(nestedKeyDir, dataDir)
		if err == nil {
			t.Fatalf("expected error when non-existent keyDir (%s) is inside dataDir (%s), got nil", nestedKeyDir, dataDir)
		}
		if !strings.Contains(err.Error(), "resolves inside workspace directory") {
			t.Fatalf("expected workspace containment error, got %v", err)
		}
		assertPreserved(t, legacyPath, nestedKeyDir)
	})

	t.Run("symlink_keydir_to_datadir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires POSIX environment")
		}
		dataDir := t.TempDir()
		linkParent := t.TempDir()
		keyDirLink := filepath.Join(linkParent, "app-link")
		if err := os.Symlink(dataDir, keyDirLink); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(keyDirLink, dataDir)
		if err == nil {
			t.Fatalf("expected error when keyDir symlink (%s -> %s) aliases dataDir, got nil", keyDirLink, dataDir)
		}
		assertPreserved(t, legacyPath, keyDirLink)
	})

	t.Run("symlink_keydir_to_nested_datadir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires POSIX environment")
		}
		dataDir := t.TempDir()
		nested := filepath.Join(dataDir, "nested")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		linkParent := t.TempDir()
		keyDirLink := filepath.Join(linkParent, "nested-link")
		if err := os.Symlink(nested, keyDirLink); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(dataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(keyDirLink, dataDir)
		if err == nil {
			t.Fatalf("expected error when keyDir symlink (%s -> %s) resolves inside dataDir, got nil", keyDirLink, nested)
		}
		assertPreserved(t, legacyPath, nested)
		if _, err := os.Stat(filepath.Join(nested, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not write migrated key into symlinked nested workspace dir %s", nested)
		}
	})

	t.Run("symlink_datadir_to_keydir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires POSIX environment")
		}
		keyDir := t.TempDir()
		linkParent := t.TempDir()
		dataDirLink := filepath.Join(linkParent, "data-link")
		if err := os.Symlink(keyDir, dataDirLink); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(keyDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(keyDir, dataDirLink)
		if err == nil {
			t.Fatalf("expected error when dataDir symlink (%s -> %s) aliases keyDir, got nil", dataDirLink, keyDir)
		}
		assertPreserved(t, legacyPath, keyDir)
	})

	t.Run("symlink_datadir_parent_of_keydir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires POSIX environment")
		}
		realDataDir := t.TempDir()
		nestedKeyDir := filepath.Join(realDataDir, "inner", "keys")
		if err := os.MkdirAll(nestedKeyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkParent := t.TempDir()
		dataDirLink := filepath.Join(linkParent, "ws-link")
		if err := os.Symlink(realDataDir, dataDirLink); err != nil {
			t.Fatal(err)
		}
		legacyPath := filepath.Join(realDataDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		err := MigrateLegacyJWTKey(nestedKeyDir, dataDirLink)
		if err == nil {
			t.Fatalf("expected error when dataDir symlink (%s -> %s) contains keyDir (%s), got nil", dataDirLink, realDataDir, nestedKeyDir)
		}
		assertPreserved(t, legacyPath, nestedKeyDir)
		if _, err := os.Stat(filepath.Join(nestedKeyDir, legacyJWTKeyFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not write migrated key into nested keyDir %s under symlinked workspace", nestedKeyDir)
		}
	})
}

func TestMigrateLegacyJWTKeySymlinkedIsolatedDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires POSIX environment")
	}
	realKeyDir := t.TempDir()
	realDataDir := t.TempDir()
	linkRoot := t.TempDir()
	keyDirLink := filepath.Join(linkRoot, "keys-link")
	dataDirLink := filepath.Join(linkRoot, "data-link")
	if err := os.Symlink(realKeyDir, keyDirLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDataDir, dataDirLink); err != nil {
		t.Fatal(err)
	}

	origKey := "symlinked-isolated-key-0123456789abcdef\n"
	legacyPath := filepath.Join(realDataDir, legacyJWTKeyFilename)
	if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := MigrateLegacyJWTKey(keyDirLink, dataDirLink); err != nil {
		t.Fatalf("MigrateLegacyJWTKey() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(realKeyDir, legacyJWTKeyFilename))
	if err != nil {
		t.Fatalf("read migrated key: %v", err)
	}
	if string(got) != origKey {
		t.Fatalf("migrated key = %q, want %q", string(got), origKey)
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy key %s to be removed from real workspace, stat err=%v", legacyPath, err)
	}
	assertWorkspaceDoesNotExposeLegacyJWTKey(t, dataDirLink)
}

func TestMigrateLegacyJWTKeyEmptyDataDirUsesActualWorkspace(t *testing.T) {
	t.Run("isolated_keydir_migrates_cwd", func(t *testing.T) {
		workDir := t.TempDir()
		keyDir := t.TempDir()
		t.Chdir(workDir)

		origKey := "empty-datadir-workspace-key-0123456789abcdef\n"
		legacyPath := filepath.Join(workDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(keyDir, ""); err != nil {
			t.Fatalf("MigrateLegacyJWTKey(keyDir, \"\") error = %v", err)
		}

		got, err := os.ReadFile(filepath.Join(keyDir, legacyJWTKeyFilename))
		if err != nil {
			t.Fatalf("read migrated key: %v", err)
		}
		if string(got) != origKey {
			t.Fatalf("migrated key = %q, want %q", string(got), origKey)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy key %s to be removed from CWD workspace, stat err=%v", legacyPath, err)
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, workDir)
	})

	t.Run("whitespace_datadir_migrates_cwd", func(t *testing.T) {
		workDir := t.TempDir()
		keyDir := t.TempDir()
		t.Chdir(workDir)

		origKey := "whitespace-datadir-workspace-key-fedcba9876543210\n"
		legacyPath := filepath.Join(workDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(keyDir, "   "); err != nil {
			t.Fatalf("MigrateLegacyJWTKey(keyDir, \"   \") error = %v", err)
		}

		got, err := os.ReadFile(filepath.Join(keyDir, legacyJWTKeyFilename))
		if err != nil {
			t.Fatalf("read migrated key: %v", err)
		}
		if string(got) != origKey {
			t.Fatalf("migrated key = %q, want %q", string(got), origKey)
		}
		if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy key %s to be removed from CWD workspace, stat err=%v", legacyPath, err)
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, workDir)
	})

	t.Run("same_or_nested_keydir_with_empty_datadir_fails_closed", func(t *testing.T) {
		workDir := t.TempDir()
		nestedKeyDir := filepath.Join(workDir, "keys")
		if err := os.MkdirAll(nestedKeyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workDir)

		origKey := "empty-datadir-unsafe-key-0123456789abcdef\n"
		legacyPath := filepath.Join(workDir, legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := MigrateLegacyJWTKey(workDir, ""); err == nil {
			t.Fatalf("expected error when keyDir equals CWD with empty dataDir, got nil")
		}
		if err := MigrateLegacyJWTKey(nestedKeyDir, ""); err == nil {
			t.Fatalf("expected error when keyDir is nested inside CWD with empty dataDir, got nil")
		}
		got, err := os.ReadFile(legacyPath)
		if err != nil || string(got) != origKey {
			t.Fatalf("expected source legacy key to remain intact, got=(%q, %v)", string(got), err)
		}
	})

	t.Run("manager_dir_unifies_empty_datadir", func(t *testing.T) {
		workDir := t.TempDir()
		keyDir := t.TempDir()
		t.Chdir(workDir)

		m, err := NewManager("", "")
		if err != nil {
			t.Skipf("postgres unavailable (%v)", err)
		}
		t.Cleanup(func() { _ = m.Close() })

		wantDir, err := filepath.EvalSymlinks(workDir)
		if err != nil {
			t.Fatal(err)
		}
		gotDir, err := filepath.EvalSymlinks(m.Dir())
		if err != nil {
			t.Fatal(err)
		}
		if gotDir != wantDir {
			t.Fatalf("m.Dir() = %q (real %q), want %q", m.Dir(), gotDir, wantDir)
		}

		origKey := "manager-empty-datadir-key-0123456789abcdef\n"
		legacyPath := filepath.Join(m.Dir(), legacyJWTKeyFilename)
		if err := os.WriteFile(legacyPath, []byte(origKey), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyJWTKey(keyDir, m.Dir()); err != nil {
			t.Fatalf("MigrateLegacyJWTKey(keyDir, m.Dir()) error = %v", err)
		}
		got, err := os.ReadFile(filepath.Join(keyDir, legacyJWTKeyFilename))
		if err != nil || string(got) != origKey {
			t.Fatalf("migrated key = (%q, %v), want %q", string(got), err, origKey)
		}
		assertWorkspaceDoesNotExposeLegacyJWTKey(t, m.Dir())
	})
}

var authTestSchemaSeq atomic.Uint64

const envAuthTestPGDSN = "ARTEX_TEST_PG_DSN"

// resolveExplicitAuthTestPGDSN returns an explicitly configured PostgreSQL DSN
// from the environment ONLY (ARTEX_TEST_PG_DSN > ARTEX_PG_DSN). It intentionally
// never falls back to config.json so destructive auth tests cannot silently
// connect to a user's application database.
func resolveExplicitAuthTestPGDSN() (dsn, envName string, ok bool) {
	if v := strings.TrimSpace(os.Getenv(envAuthTestPGDSN)); v != "" {
		return v, envAuthTestPGDSN, true
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "ARTEX_PG_DSN", true
	}
	return "", "", false
}

// dsnWithSearchPath returns a copy of baseDSN pinned strictly to schema via
// PostgreSQL's search_path connection parameter (excluding public).
func dsnWithSearchPath(baseDSN, schema string) (string, error) {
	if strings.Contains(baseDSN, "://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			return "", err
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return baseDSN + " search_path=" + schema, nil
}

// createIsolatedAuthTestSchema creates a disposable PostgreSQL schema for a
// single test and registers cleanup to drop it after the test finishes.
// Tests skip if no explicit PostgreSQL test env var is set or if PostgreSQL /
// schema creation is unavailable.
func createIsolatedAuthTestSchema(t *testing.T) (isolatedDSN, schema string) {
	t.Helper()
	baseDSN, _, ok := resolveExplicitAuthTestPGDSN()
	if !ok {
		t.Skipf("skipping auth DB test: set %s or ARTEX_PG_DSN to run in an isolated PostgreSQL schema", envAuthTestPGDSN)
	}
	admin, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if err := admin.Ping(); err != nil {
		_ = admin.Close()
		t.Skipf("postgres unavailable (%v)", err)
	}

	seq := authTestSchemaSeq.Add(1)
	schema = fmt.Sprintf("artex_auth_test_%d_%d", time.Now().UnixNano(), seq)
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

	isolatedDSN, err = dsnWithSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatalf("build isolated DSN for schema %s: %v", schema, err)
	}
	return isolatedDSN, schema
}

// openIsolatedAuthTestDB opens a *db.DB pinned strictly to a freshly created
// disposable schema. Because createIsolatedAuthTestSchema registers
// DROP SCHEMA ... CASCADE immediately upon schema creation, any error during
// subsequent seeding or test execution leaves zero residual data behind.
func openIsolatedAuthTestDB(t *testing.T) (store *db.DB, isolatedDSN, schema string) {
	t.Helper()
	isolatedDSN, schema = createIsolatedAuthTestSchema(t)
	store, err := db.Open(isolatedDSN)
	if err != nil {
		t.Fatalf("open isolated auth test DB in schema %s: %v", schema, err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var curSchema string
	if err := store.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("verify current_schema: %v", err)
	}
	if curSchema != schema || curSchema == "public" {
		t.Fatalf("expected isolated schema %q, got %q", schema, curSchema)
	}
	return store, isolatedDSN, schema
}

func setupAuthTestServer(t *testing.T, initialPassword string) (*Server, http.Handler) {
	t.Helper()
	isolatedDSN, schema := createIsolatedAuthTestSchema(t)
	t.Setenv("ARTEX_PG_DSN", isolatedDSN)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager in isolated schema %s: %v", schema, err)
	}
	t.Cleanup(func() { _ = m.Close() })

	var curSchema string
	if err := m.pg.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("verify current_schema: %v", err)
	}
	if curSchema != schema {
		t.Fatalf("auth test expected isolated schema %q, got %q", schema, curSchema)
	}

	if initialPassword != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(initialPassword), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("bcrypt: %v", err)
		}
		if _, err := m.pg.BootstrapInitialAdmin("", "admin", "admin@example.invalid", "Admin", string(hash)); err != nil {
			t.Fatalf("BootstrapInitialAdmin: %v", err)
		}
	}

	s := &Server{
		m:            m,
		loginLimiter: newLoginRateLimiter(3, time.Minute),
	}
	return s, s.Handler()
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAuthLoginSetsHttpOnlyCookieAndRejectsQueryToken(t *testing.T) {
	s, h := setupAuthTestServer(t, "correct-horse-1")

	// Login over HTTPS behind a configured trusted proxy -> Secure cookie and forwarded client IP.
	if err := s.SetTrustedProxies("10.0.0.0/8"); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"correct-horse-1"}`))
	loginReq.RemoteAddr = "10.0.0.10:43210"
	loginReq.Header.Set("X-Forwarded-For", "198.51.100.10")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d want 200; body=%s", loginRec.Code, loginRec.Body.String())
	}
	if strings.Contains(loginRec.Body.String(), `"token"`) {
		t.Fatalf("login JSON body must not expose raw token: %s", loginRec.Body.String())
	}
	cookie := findCookie(loginRec.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Value == "" {
		t.Fatalf("expected %s Set-Cookie header, got %v", sessionCookieName, loginRec.Header().Values("Set-Cookie"))
	}
	if !cookie.HttpOnly {
		t.Fatalf("expected HttpOnly=true on session cookie")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSite=Lax, got %v", cookie.SameSite)
	}
	if !cookie.Secure {
		t.Fatalf("expected Secure=true when X-Forwarded-Proto=https")
	}

	// Verify local HTTP login sets Secure=false so local dev works.
	httpLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"correct-horse-1"}`))
	httpLoginReq.RemoteAddr = "127.0.0.1:43211"
	httpLoginRec := httptest.NewRecorder()
	h.ServeHTTP(httpLoginRec, httpLoginReq)
	if httpLoginRec.Code != http.StatusOK {
		t.Fatalf("local HTTP login status=%d want 200", httpLoginRec.Code)
	}
	httpCookie := findCookie(httpLoginRec.Result().Cookies(), sessionCookieName)
	if httpCookie == nil || httpCookie.Secure {
		t.Fatalf("expected Secure=false on plain HTTP login, got %+v", httpCookie)
	}

	// Valid session cookie accesses /api/auth/me and protected routes.
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("/api/auth/me status=%d want 200; body=%s", meRec.Code, meRec.Body.String())
	}

	// Passing the valid session token via ?token= query parameter MUST return 401.
	queryReq := httptest.NewRequest(http.MethodGet, "/api/logs?token="+cookie.Value, nil)
	queryRec := httptest.NewRecorder()
	h.ServeHTTP(queryRec, queryReq)
	if queryRec.Code != http.StatusUnauthorized {
		t.Fatalf("protected route with ?token= status=%d want 401; body=%s", queryRec.Code, queryRec.Body.String())
	}

	// Audit event recorded for session creation without leaking raw token.
	events, err := s.m.pg.ListAuthAuditEvents(10)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundCreated := false
	for _, ev := range events {
		if ev.Event == "session.created" && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			foundCreated = true
		}
		if strings.Contains(ev.SessionID, cookie.Value) || strings.Contains(ev.Reason, cookie.Value) {
			t.Fatalf("audit event leaked raw session token: %+v", ev)
		}
	}
	if !foundCreated {
		t.Fatalf("expected session.created audit event for 198.51.100.10, got %+v", events)
	}
}

func TestAuthLogoutRevokesSessionAndBlocksReplay(t *testing.T) {
	s, h := setupAuthTestServer(t, "correct-horse-2")

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"correct-horse-2"}`))
	loginReq.RemoteAddr = "198.51.100.10:50000"
	loginReq.TLS = &tls.ConnectionState{}
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d want 200", loginRec.Code)
	}
	cookie := findCookie(loginRec.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Value == "" {
		t.Fatalf("missing session cookie")
	}

	// Logout revokes the session and clears the cookie.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.RemoteAddr = "198.51.100.10:50001"
	logoutReq.TLS = &tls.ConnectionState{}
	logoutReq.AddCookie(cookie)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status=%d want 200; body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	cleared := findCookie(logoutRec.Result().Cookies(), sessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("expected cleared cookie on logout, got %+v", cleared)
	}

	// Replay attempt with the captured cookie MUST immediately fail with 401.
	replayReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	replayReq.AddCookie(cookie)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed cookie status=%d want 401; body=%s", replayRec.Code, replayRec.Body.String())
	}

	// Structured session.revoked audit event must be written.
	events, err := s.m.pg.ListAuthAuditEvents(10)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRevoked := false
	for _, ev := range events {
		if ev.Event == "session.revoked" && ev.Reason == "user_logout" && ev.RevokedAt != nil && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("expected session.revoked(user_logout) audit event, got %+v", events)
	}
}

func TestAuthChangePasswordRevokesAllSessionsAndWritesAuditEvent(t *testing.T) {
	s, h := setupAuthTestServer(t, "old-password-123")

	login := func(ip string) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"old-password-123"}`))
		req.RemoteAddr = ip + ":51000"
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login(%s) status=%d want 200; body=%s", ip, rec.Code, rec.Body.String())
		}
		c := findCookie(rec.Result().Cookies(), sessionCookieName)
		if c == nil || c.Value == "" {
			t.Fatalf("login(%s) missing cookie", ip)
		}
		return c
	}

	sessionA := login("198.51.100.10")
	sessionB := login("198.51.100.11")

	changeReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"old-password-123","new_password":"new-password-456"}`))
	changeReq.RemoteAddr = "198.51.100.10:51002"
	changeReq.TLS = &tls.ConnectionState{}
	changeReq.AddCookie(sessionA)
	changeRec := httptest.NewRecorder()
	h.ServeHTTP(changeRec, changeReq)
	if changeRec.Code != http.StatusOK {
		t.Fatalf("change-password status=%d want 200; body=%s", changeRec.Code, changeRec.Body.String())
	}

	// Both session A and session B MUST receive 401 immediately.
	for name, c := range map[string]*http.Cookie{"sessionA": sessionA, "sessionB": sessionB} {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s after password change: status=%d want 401", name, rec.Code)
		}
	}

	// Audit events must include session.revoked with reason password_changed.
	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	revokedCount := 0
	for _, ev := range events {
		if ev.Event == "session.revoked" && ev.Reason == "password_changed" && ev.RevokedAt != nil && ev.SourceIP == "198.51.100.10" && ev.Transport == "cookie_httponly_secure" {
			revokedCount++
		}
		if strings.Contains(ev.Reason, "old-password-123") || strings.Contains(ev.Reason, "new-password-456") {
			t.Fatalf("audit event leaked password: %+v", ev)
		}
	}
	if revokedCount < 2 {
		t.Fatalf("expected at least 2 session.revoked(password_changed) audit events, got %d (%+v)", revokedCount, events)
	}
}

func TestAuthChangePasswordRollsBackOnSessionRevocationFailure(t *testing.T) {
	s, h := setupAuthTestServer(t, "old-password-123")

	login := func(password, ip string) (*httptest.ResponseRecorder, *http.Cookie) {
		body := fmt.Sprintf(`{"username":"admin","password":%q}`, password)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		req.RemoteAddr = ip + ":51500"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, findCookie(rec.Result().Cookies(), sessionCookieName)
	}

	recA, sessionA := login("old-password-123", "198.51.100.20")
	if recA.Code != http.StatusOK || sessionA == nil {
		t.Fatalf("login A failed: status=%d body=%s", recA.Code, recA.Body.String())
	}
	recB, sessionB := login("old-password-123", "198.51.100.21")
	if recB.Code != http.StatusOK || sessionB == nil {
		t.Fatalf("login B failed: status=%d body=%s", recB.Code, recB.Body.String())
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	fnName := "fail_change_pw_revoke_" + suffix
	trgName := "trg_fail_change_pw_revoke_" + suffix
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON user_sessions`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)
	})

	if _, err := s.m.pg.Exec(fmt.Sprintf(`
CREATE FUNCTION %s() RETURNS trigger AS $$
BEGIN
	IF NEW.revoked_reason = 'password_changed' THEN
		RAISE EXCEPTION 'simulated session revocation outage';
	END IF;
	RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON user_sessions
	FOR EACH ROW EXECUTE FUNCTION %s();`, fnName, trgName, fnName)); err != nil {
		t.Fatalf("install failure trigger: %v", err)
	}

	changeReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"old-password-123","new_password":"new-password-456"}`))
	changeReq.RemoteAddr = "198.51.100.20:51502"
	changeReq.Header.Set("X-Forwarded-Proto", "https")
	changeReq.AddCookie(sessionA)
	changeRec := httptest.NewRecorder()
	h.ServeHTTP(changeRec, changeReq)
	if changeRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("change-password status=%d want 503; body=%s", changeRec.Code, changeRec.Body.String())
	}
	if cleared := findCookie(changeRec.Result().Cookies(), sessionCookieName); cleared != nil {
		t.Fatalf("expected session cookie not to be cleared on rolled-back password change, got %+v", cleared)
	}

	// Remove the trigger so normal auth operations can be inspected cleanly.
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS ` + trgName + ` ON user_sessions`)
	_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fnName + `()`)

	// Both existing sessions MUST still be valid (session revocation rolled back).
	for name, c := range map[string]*http.Cookie{"sessionA": sessionA, "sessionB": sessionB} {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s after rolled-back password change: status=%d want 200; body=%s", name, rec.Code, rec.Body.String())
		}
	}

	// New password MUST NOT have taken effect.
	newLoginRec, _ := login("new-password-456", "198.51.100.22")
	if newLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("login with rolled-back new password: status=%d want 401; body=%s", newLoginRec.Code, newLoginRec.Body.String())
	}

	// Old password MUST still work.
	oldLoginRec, _ := login("old-password-123", "198.51.100.23")
	if oldLoginRec.Code != http.StatusOK {
		t.Fatalf("login with original password after rollback: status=%d want 200; body=%s", oldLoginRec.Code, oldLoginRec.Body.String())
	}
}

func TestAuthLoginRateLimitingEmits429AndAuditEvent(t *testing.T) {
	s, h := setupAuthTestServer(t, "real-password-999")

	for i := range 3 {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong-password"}`))
		req.RemoteAddr = "198.51.100.10:52000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d want 401", i+1, rec.Code)
		}
	}

	// 4th attempt from the same IP must be rate-limited with 429.
	limitedReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"real-password-999"}`))
	limitedReq.RemoteAddr = "198.51.100.10:52001"
	limitedRec := httptest.NewRecorder()
	h.ServeHTTP(limitedRec, limitedReq)
	if limitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited login status=%d want 429; body=%s", limitedRec.Code, limitedRec.Body.String())
	}
	if limitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// A different IP is not blocked.
	otherIPReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"real-password-999"}`))
	otherIPReq.RemoteAddr = "198.51.100.99:52002"
	otherIPRec := httptest.NewRecorder()
	h.ServeHTTP(otherIPRec, otherIPReq)
	if otherIPRec.Code != http.StatusOK {
		t.Fatalf("other IP login status=%d want 200; body=%s", otherIPRec.Code, otherIPRec.Body.String())
	}

	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRateLimit := false
	for _, ev := range events {
		if ev.Event == "auth.login.rate_limited" && ev.Reason == "rate_limit_exceeded" && ev.SourceIP == "198.51.100.10" {
			if ev.Actor != unauthenticatedAuditActor || ev.Subject != "" {
				t.Fatalf("rate-limited event must be unauthenticated with empty subject, got %+v", ev)
			}
			foundRateLimit = true
		}
	}
	if !foundRateLimit {
		t.Fatalf("expected auth.login.rate_limited audit event, got %+v", events)
	}
}

func TestRequireAuthFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "some-opaque-session"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("requireAuth status=%d want 503 on DB outage; body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthAuditSyntheticReferenceSchema(t *testing.T) {
	revokedAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ev := db.AuthAuditEvent{
		Event:     "session.revoked",
		Actor:     "reviewer.alice@example.invalid",
		Subject:   "reviewer.alice@example.invalid",
		SessionID: "syn-jti-001",
		Reason:    "password_changed",
		RevokedAt: &revokedAt,
		SourceIP:  "198.51.100.10",
		Transport: "cookie_httponly_secure",
	}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for k, want := range map[string]string{
		"event":      "session.revoked",
		"actor":      "reviewer.alice@example.invalid",
		"subject":    "reviewer.alice@example.invalid",
		"session_id": "syn-jti-001",
		"reason":     "password_changed",
		"source_ip":  "198.51.100.10",
		"transport":  "cookie_httponly_secure",
	} {
		if got[k] != want {
			t.Fatalf("field %q = %v, want %q", k, got[k], want)
		}
	}
	if _, ok := got["revoked_at"].(string); !ok {
		t.Fatalf("missing revoked_at in serialized audit event: %s", string(data))
	}
}

func TestClientIPAndRateLimitDirectConnectionIgnoresForwardedHeaders(t *testing.T) {
	t.Setenv(envTrustedProxies, "")
	s, h := setupAuthTestServer(t, "direct-password-123")

	// Direct connection: rotating X-Forwarded-For / X-Real-IP headers MUST NOT
	// bypass per-IP login rate limiting or forge audit source_ip, and spoofed
	// X-Forwarded-Proto MUST NOT mark cookies Secure without TLS.
	for i := range 3 {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong-password"}`))
		req.RemoteAddr = "203.0.113.50:54000"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", i+10))
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("direct attempt %d: status=%d want 401", i+1, rec.Code)
		}
	}

	// 4th attempt from the same peer IP with yet another spoofed XFF MUST be rate-limited.
	blockedReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"direct-password-123"}`))
	blockedReq.RemoteAddr = "203.0.113.50:54001"
	blockedReq.Header.Set("X-Forwarded-For", "198.51.100.99")
	blockedReq.Header.Set("X-Real-IP", "198.51.100.99")
	blockedRec := httptest.NewRecorder()
	h.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("direct spoofed XFF should still be rate-limited: status=%d want 429; body=%s", blockedRec.Code, blockedRec.Body.String())
	}

	// A different direct peer IP succeeds, and spoofed X-Forwarded-Proto=https is ignored.
	okReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"direct-password-123"}`))
	okReq.RemoteAddr = "203.0.113.51:54002"
	okReq.Header.Set("X-Forwarded-For", "198.51.100.200")
	okReq.Header.Set("X-Forwarded-Proto", "https")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("direct login from other peer status=%d want 200; body=%s", okRec.Code, okRec.Body.String())
	}
	cookie := findCookie(okRec.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Secure {
		t.Fatalf("direct HTTP login with spoofed X-Forwarded-Proto must set Secure=false, got %+v", cookie)
	}

	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRateLimit := false
	foundCreated := false
	for _, ev := range events {
		if strings.HasPrefix(ev.SourceIP, "198.51.100.") {
			t.Fatalf("direct deployment audit event must not trust spoofed forwarded IP: %+v", ev)
		}
		if ev.Event == "auth.login.rate_limited" && ev.SourceIP == "203.0.113.50" {
			foundRateLimit = true
		}
		if ev.Event == "session.created" && ev.SourceIP == "203.0.113.51" && ev.Transport == "cookie_httponly" {
			foundCreated = true
		}
	}
	if !foundRateLimit {
		t.Fatalf("expected auth.login.rate_limited audit event for peer 203.0.113.50, got %+v", events)
	}
	if !foundCreated {
		t.Fatalf("expected session.created audit event for peer 203.0.113.51 with cookie_httponly, got %+v", events)
	}
}

func TestClientIPAndRateLimitTrustedProxyDeployment(t *testing.T) {
	t.Setenv(envTrustedProxies, "127.0.0.1,10.0.0.0/8")
	s, h := setupAuthTestServer(t, "proxy-password-123")

	// 1. Requests via trusted proxy 10.0.0.5: rightmost untrusted XFF IP is used
	// even if client prepends a spoofed leftmost IP (192.0.2.1).
	for i := range 3 {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong-password"}`))
		req.RemoteAddr = "10.0.0.5:55000"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d, 198.51.100.10, 10.0.0.2", i+1))
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("proxied attempt %d: status=%d want 401", i+1, rec.Code)
		}
	}

	// 4th attempt for client 198.51.100.10 through trusted proxy is rate-limited (429).
	limitedReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"proxy-password-123"}`))
	limitedReq.RemoteAddr = "10.0.0.5:55001"
	limitedReq.Header.Set("X-Forwarded-For", "192.0.2.99, 198.51.100.10")
	limitedReq.Header.Set("X-Forwarded-Proto", "https")
	limitedRec := httptest.NewRecorder()
	h.ServeHTTP(limitedRec, limitedReq)
	if limitedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("proxied client 198.51.100.10 status=%d want 429; body=%s", limitedRec.Code, limitedRec.Body.String())
	}

	// Another client (198.51.100.11 via X-Real-IP) behind the SAME trusted proxy
	// is NOT blocked and gets Secure=true cookie from X-Forwarded-Proto: https.
	otherClientReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"proxy-password-123"}`))
	otherClientReq.RemoteAddr = "10.0.0.5:55002"
	otherClientReq.Header.Set("X-Real-IP", "198.51.100.11")
	otherClientReq.Header.Set("X-Forwarded-Proto", "https")
	otherClientRec := httptest.NewRecorder()
	h.ServeHTTP(otherClientRec, otherClientReq)
	if otherClientRec.Code != http.StatusOK {
		t.Fatalf("other proxied client status=%d want 200; body=%s", otherClientRec.Code, otherClientRec.Body.String())
	}
	proxiedCookie := findCookie(otherClientRec.Result().Cookies(), sessionCookieName)
	if proxiedCookie == nil || !proxiedCookie.Secure {
		t.Fatalf("trusted proxy with X-Forwarded-Proto=https must set Secure=true, got %+v", proxiedCookie)
	}

	// 2. Untrusted peer (203.0.113.77) attempting to spoof XFF/X-Forwarded-Proto
	// while trusted proxies are configured MUST still have forwarded headers ignored.
	untrustedReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"proxy-password-123"}`))
	untrustedReq.RemoteAddr = "203.0.113.77:55003"
	untrustedReq.Header.Set("X-Forwarded-For", "198.51.100.10")
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	untrustedRec := httptest.NewRecorder()
	h.ServeHTTP(untrustedRec, untrustedReq)
	if untrustedRec.Code != http.StatusOK {
		t.Fatalf("untrusted peer login status=%d want 200; body=%s", untrustedRec.Code, untrustedRec.Body.String())
	}
	untrustedCookie := findCookie(untrustedRec.Result().Cookies(), sessionCookieName)
	if untrustedCookie == nil || untrustedCookie.Secure {
		t.Fatalf("untrusted peer with spoofed X-Forwarded-Proto must set Secure=false, got %+v", untrustedCookie)
	}

	events, err := s.m.pg.ListAuthAuditEvents(30)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}
	foundRateLimit := false
	foundProxiedCreated := false
	foundUntrustedCreated := false
	for _, ev := range events {
		if strings.HasPrefix(ev.SourceIP, "192.0.2.") {
			t.Fatalf("leftmost spoofed XFF IP must not appear in audit events: %+v", ev)
		}
		if ev.Event == "auth.login.rate_limited" && ev.SourceIP == "198.51.100.10" {
			foundRateLimit = true
		}
		if ev.Event == "session.created" && ev.SourceIP == "198.51.100.11" && ev.Transport == "cookie_httponly_secure" {
			foundProxiedCreated = true
		}
		if ev.Event == "session.created" && ev.SourceIP == "203.0.113.77" && ev.Transport == "cookie_httponly" {
			foundUntrustedCreated = true
		}
	}
	if !foundRateLimit {
		t.Fatalf("expected auth.login.rate_limited audit event for 198.51.100.10, got %+v", events)
	}
	if !foundProxiedCreated {
		t.Fatalf("expected session.created audit event for 198.51.100.11 (cookie_httponly_secure), got %+v", events)
	}
	if !foundUntrustedCreated {
		t.Fatalf("expected session.created audit event for 203.0.113.77 (cookie_httponly), got %+v", events)
	}
}

func TestSetupAuthTestServerSkipsWithoutExplicitIsolatedEnv(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable"}}`), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv(envAuthTestPGDSN, "")
	t.Setenv("ARTEX_PG_DSN", "")

	if dsn, envName, ok := resolveExplicitAuthTestPGDSN(); ok {
		t.Fatalf("expected no explicit auth test DSN when env vars are unset, got %s=%q", envName, dsn)
	}

	reachedAfterSetup := false
	t.Run("skips_without_env", func(t *testing.T) {
		setupAuthTestServer(t, "should-skip-password")
		reachedAfterSetup = true
	})
	if reachedAfterSetup {
		t.Fatalf("setupAuthTestServer must skip when explicit isolated PostgreSQL env vars are unset")
	}
}

type preExistingAuthFixtures struct {
	sentinelUserID         string
	sentinelSessionID      string
	sentinelTokenHash      string
	sentinelAuditSessionID string
	sentinelSettingKey     string
	sentinelSettingVal     string
	origPassHash           string
	savedAuditID           int64
}

// seedPreExistingAuthFixtures seeds simulated pre-existing auth records into an
// already-isolated disposable schema store. Callers must pass a *db.DB returned
// by openIsolatedAuthTestDB so schema-level DROP ... CASCADE cleanup is already
// registered before any write occurs.
func seedPreExistingAuthFixtures(store *db.DB, suffix string) (*preExistingAuthFixtures, error) {
	f := &preExistingAuthFixtures{
		sentinelUserID:         "preexisting-usr-" + suffix,
		sentinelSessionID:      "preexisting-ses-" + suffix,
		sentinelTokenHash:      hashSessionToken("preexisting-raw-token-" + suffix),
		sentinelAuditSessionID: "preexisting-audit-" + suffix,
		sentinelSettingKey:     "test.auth.preexisting." + suffix,
		sentinelSettingVal:     "keep-me-intact-" + suffix,
		origPassHash:           "preexisting-bcrypt-sentinel-" + suffix,
	}
	if err := store.SetSetting(authPassKey, f.origPassHash); err != nil {
		return f, fmt.Errorf("seed sentinel password setting: %w", err)
	}
	if err := store.SetSetting(f.sentinelSettingKey, f.sentinelSettingVal); err != nil {
		return f, fmt.Errorf("seed sentinel setting: %w", err)
	}
	if _, err := store.CreateUser(f.sentinelUserID, "sentinel_"+suffix, "sentinel."+suffix+"@example.invalid", "Sentinel", db.RoleAdmin, f.origPassHash, true); err != nil {
		return f, fmt.Errorf("seed sentinel user: %w", err)
	}
	if _, err := store.CreateUserSessionWithTokenHash(f.sentinelSessionID, f.sentinelUserID, f.sentinelTokenHash, time.Now().Add(time.Hour), "sentinel-ua", "198.51.100.77"); err != nil {
		return f, fmt.Errorf("seed sentinel user_session: %w", err)
	}
	savedAudit, err := store.RecordAuthAuditEvent(db.AuthAuditEvent{
		Event:     "session.created",
		Actor:     "sentinel." + suffix + "@example.invalid",
		Subject:   "sentinel." + suffix + "@example.invalid",
		SessionID: f.sentinelAuditSessionID,
		Reason:    "preexisting_sentinel",
		SourceIP:  "198.51.100.77",
		Transport: "cookie_httponly_secure",
	})
	if err != nil {
		return f, fmt.Errorf("seed sentinel auth_audit_event: %w", err)
	}
	f.savedAuditID = savedAudit.ID
	return f, nil
}

// assertNoSentinelRowsInPublicSchema performs read-only checks against the
// database's public schema (without running migrations or writing anything) to
// confirm test fixtures never leaked into the base application schema.
func assertNoSentinelRowsInPublicSchema(t *testing.T, adminDB *sql.DB, f *preExistingAuthFixtures) {
	t.Helper()
	checkTable := func(table, query string, args ...any) {
		var reg sql.NullString
		if err := adminDB.QueryRow(`SELECT to_regclass($1)::text`, "public."+table).Scan(&reg); err != nil {
			t.Fatalf("check public.%s existence: %v", table, err)
		}
		if !reg.Valid || reg.String == "" {
			return
		}
		var count int
		if err := adminDB.QueryRow(query, args...).Scan(&count); err != nil {
			t.Fatalf("read-only check public.%s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("expected 0 sentinel rows in public.%s, found %d", table, count)
		}
	}
	checkTable("settings", `SELECT count(*) FROM public.settings WHERE key = $1`, f.sentinelSettingKey)
	checkTable("users", `SELECT count(*) FROM public.users WHERE id = $1`, f.sentinelUserID)
	checkTable("user_sessions", `SELECT count(*) FROM public.user_sessions WHERE id = $1`, f.sentinelSessionID)
	checkTable("auth_audit_events", `SELECT count(*) FROM public.auth_audit_events WHERE session_id = $1`, f.sentinelAuditSessionID)
}

func TestSetupAuthTestServerIsolatesPreExistingAuthRecords(t *testing.T) {
	baseDSN, _, ok := resolveExplicitAuthTestPGDSN()
	if !ok {
		t.Skipf("skipping isolation assertion: set %s or ARTEX_PG_DSN", envAuthTestPGDSN)
	}

	// Open a raw read-only admin handle (NOT db.Open) for post-test schema and
	// public-schema verification so the base application database is never
	// migrated or written to.
	adminDB, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if err := adminDB.Ping(); err != nil {
		_ = adminDB.Close()
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })

	// Put simulated "pre-existing" records in their own disposable outer schema
	// rather than writing to the base/public schema.
	outerDB, outerDSN, outerSchema := openIsolatedAuthTestDB(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	fixtures, err := seedPreExistingAuthFixtures(outerDB, suffix)
	if err != nil {
		t.Fatalf("seed outer disposable fixtures: %v", err)
	}

	// Point setupAuthTestServer at the outer disposable DSN so it creates a
	// separate sibling disposable schema for the inner auth lifecycle test.
	t.Setenv(envAuthTestPGDSN, outerDSN)

	var isolatedSchema string
	t.Run("isolated_auth_lifecycle", func(t *testing.T) {
		s, h := setupAuthTestServer(t, "isolated-pass-123")
		if err := s.m.pg.QueryRow(`SELECT current_schema()`).Scan(&isolatedSchema); err != nil {
			t.Fatalf("read isolated schema: %v", err)
		}
		if isolatedSchema == "" || isolatedSchema == "public" || isolatedSchema == outerSchema {
			t.Fatalf("expected distinct non-public isolated schema, got %q (outer=%q)", isolatedSchema, outerSchema)
		}

		// Login, change password (bulk revokes sessions inside the isolated schema),
		// re-login with new password, and logout.
		loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"isolated-pass-123"}`))
		loginReq.RemoteAddr = "198.51.100.10:56000"
		loginRec := httptest.NewRecorder()
		h.ServeHTTP(loginRec, loginReq)
		if loginRec.Code != http.StatusOK {
			t.Fatalf("isolated login status=%d want 200; body=%s", loginRec.Code, loginRec.Body.String())
		}
		c1 := findCookie(loginRec.Result().Cookies(), sessionCookieName)
		if c1 == nil {
			t.Fatalf("missing session cookie")
		}

		chReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"isolated-pass-123","new_password":"isolated-pass-456"}`))
		chReq.RemoteAddr = "198.51.100.10:56001"
		chReq.AddCookie(c1)
		chRec := httptest.NewRecorder()
		h.ServeHTTP(chRec, chReq)
		if chRec.Code != http.StatusOK {
			t.Fatalf("isolated change-password status=%d want 200; body=%s", chRec.Code, chRec.Body.String())
		}

		login2Req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"isolated-pass-456"}`))
		login2Req.RemoteAddr = "198.51.100.10:56002"
		login2Rec := httptest.NewRecorder()
		h.ServeHTTP(login2Rec, login2Req)
		if login2Rec.Code != http.StatusOK {
			t.Fatalf("isolated re-login status=%d want 200; body=%s", login2Rec.Code, login2Rec.Body.String())
		}
		c2 := findCookie(login2Rec.Result().Cookies(), sessionCookieName)
		if c2 == nil {
			t.Fatalf("missing re-login session cookie")
		}

		logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		logoutReq.RemoteAddr = "198.51.100.10:56003"
		logoutReq.AddCookie(c2)
		logoutRec := httptest.NewRecorder()
		h.ServeHTTP(logoutRec, logoutReq)
		if logoutRec.Code != http.StatusOK {
			t.Fatalf("isolated logout status=%d want 200; body=%s", logoutRec.Code, logoutRec.Body.String())
		}
	})

	// Pre-existing session in the outer disposable schema MUST remain intact and unrevoked.
	sess, outerUser, err := outerDB.ValidateUserSessionByTokenHash(fixtures.sentinelTokenHash)
	if err != nil {
		t.Fatalf("ValidateUserSessionByTokenHash on outer schema: %v", err)
	}
	if sess == nil || sess.ID != fixtures.sentinelSessionID || sess.RevokedAt != nil || outerUser == nil || outerUser.ID != fixtures.sentinelUserID {
		t.Fatalf("pre-existing outer session was altered or deleted: sess=%+v user=%+v", sess, outerUser)
	}

	// Pre-existing audit event in the outer disposable schema MUST remain intact.
	var auditCount int
	if err := outerDB.QueryRow(`SELECT count(*) FROM auth_audit_events WHERE id = $1 AND session_id = $2`, fixtures.savedAuditID, fixtures.sentinelAuditSessionID).Scan(&auditCount); err != nil {
		t.Fatalf("query sentinel audit event: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("pre-existing outer audit event count = %d, want 1", auditCount)
	}

	// Pre-existing settings (sentinel key and auth.password_hash) MUST remain unchanged.
	gotSentinelVal, sentinelOK, err := outerDB.GetSetting(fixtures.sentinelSettingKey)
	if err != nil || !sentinelOK || gotSentinelVal != fixtures.sentinelSettingVal {
		t.Fatalf("pre-existing sentinel setting altered: ok=%v val=%q err=%v", sentinelOK, gotSentinelVal, err)
	}
	afterPassHash, afterPassOK, err := outerDB.GetSetting(authPassKey)
	if err != nil {
		t.Fatalf("read outer password setting after isolated test: %v", err)
	}
	if !afterPassOK || afterPassHash != fixtures.origPassHash {
		t.Fatalf("outer auth.password_hash was altered: before=%q after=(%v,%q)", fixtures.origPassHash, afterPassOK, afterPassHash)
	}

	// Inner disposable schema MUST have been dropped during subtest cleanup.
	if isolatedSchema == "" || isolatedSchema == "public" || isolatedSchema == outerSchema {
		t.Fatalf("expected distinct non-public isolated schema name, got %q (outer=%q)", isolatedSchema, outerSchema)
	}
	var schemaExists bool
	if err := adminDB.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, isolatedSchema).Scan(&schemaExists); err != nil {
		t.Fatalf("check dropped schema %s: %v", isolatedSchema, err)
	}
	if schemaExists {
		t.Fatalf("expected isolated test schema %q to be dropped after cleanup", isolatedSchema)
	}

	// Confirm zero fixture rows were written to the base/public schema.
	assertNoSentinelRowsInPublicSchema(t, adminDB, fixtures)
}

func TestIsolatedAuthFixtureSchemaCleansUpOnMidwayError(t *testing.T) {
	baseDSN, _, ok := resolveExplicitAuthTestPGDSN()
	if !ok {
		t.Skipf("skipping midway cleanup assertion: set %s or ARTEX_PG_DSN", envAuthTestPGDSN)
	}

	adminDB, err := sql.Open("pgx", baseDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if err := adminDB.Ping(); err != nil {
		_ = adminDB.Close()
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })

	var outerSchema string
	var partialFixtures *preExistingAuthFixtures

	t.Run("midway_seed_error", func(t *testing.T) {
		outerDB, _, schema := openIsolatedAuthTestDB(t)
		outerSchema = schema

		// Force the last fixture write (auth_audit_events INSERT) to fail midway
		// after settings, users, and user_sessions have already been written.
		if _, err := outerDB.Exec(`
CREATE FUNCTION fail_midway_audit_insert() RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'simulated midway fixture seed failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_fail_midway_audit_insert BEFORE INSERT ON auth_audit_events
	FOR EACH ROW EXECUTE FUNCTION fail_midway_audit_insert();`); err != nil {
			t.Fatalf("install midway failure trigger: %v", err)
		}

		suffix := fmt.Sprintf("midway-%d", time.Now().UnixNano())
		fixtures, seedErr := seedPreExistingAuthFixtures(outerDB, suffix)
		partialFixtures = fixtures
		if seedErr == nil {
			t.Fatalf("expected midway seed error from audit insert trigger, got nil")
		}

		// Confirm earlier steps DID commit into the disposable schema before
		// the midway error occurred, so we are genuinely verifying cleanup of
		// partial writes.
		gotVal, gotOK, err := outerDB.GetSetting(fixtures.sentinelSettingKey)
		if err != nil || !gotOK || gotVal != fixtures.sentinelSettingVal {
			t.Fatalf("expected partial sentinel setting in disposable schema before cleanup, got ok=%v val=%q err=%v", gotOK, gotVal, err)
		}
		sess, _, err := outerDB.ValidateUserSessionByTokenHash(fixtures.sentinelTokenHash)
		if err != nil || sess == nil || sess.ID != fixtures.sentinelSessionID {
			t.Fatalf("expected partial sentinel session in disposable schema before cleanup, got sess=%+v err=%v", sess, err)
		}
		// Exit early after the midway error; t.Cleanup must drop outerSchema
		// and all partial writes with it.
	})

	if outerSchema == "" || outerSchema == "public" {
		t.Fatalf("expected non-public disposable schema name, got %q", outerSchema)
	}
	var schemaExists bool
	if err := adminDB.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, outerSchema).Scan(&schemaExists); err != nil {
		t.Fatalf("check dropped midway schema %s: %v", outerSchema, err)
	}
	if schemaExists {
		t.Fatalf("expected disposable schema %q to be dropped even after midway seed error", outerSchema)
	}
	if partialFixtures == nil {
		t.Fatalf("expected partialFixtures metadata to be populated")
	}
	assertNoSentinelRowsInPublicSchema(t, adminDB, partialFixtures)
}

func TestAuthLogoutFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	req := httptest.NewRequest("POST", "/api/auth/logout", nil)
	req = req.WithContext(withActor(req.Context(), Actor{
		ID:        "usr-1",
		Username:  "alice",
		Email:     "alice@example.invalid",
		Role:      "admin",
		SessionID: "ses-1",
	}))
	w := httptest.NewRecorder()
	s.authLogout(w, req)

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 when session revocation fails; body=%s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("must not clear %s cookie when server-side revocation fails: %+v", sessionCookieName, c)
		}
	}
}

func TestSessionCookieLogoutAndPasswordChangeRevocation(t *testing.T) {
	s, h := newRBACTestServer(t)
	if err := s.SetTrustedProxies("192.0.2.1"); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	tok, user := testAuthToken(t, s, "admin")

	// Set a real bcrypt password for change-password testing.
	rec := doAuthJSON(t, h, tok, "PATCH", "/api/users/"+user.ID, map[string]any{
		"password": "InitialPass!2026",
	})
	if rec.Code != 200 {
		t.Fatalf("set password status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Login over forwarded HTTPS behind trusted proxy -> Secure + HttpOnly + SameSite=Lax cookie.
	loginReq := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user.Email+`","password":"InitialPass!2026"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != 200 {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	if strings.Contains(loginRec.Body.String(), `"token"`) {
		t.Fatalf("login response must not leak raw token in JSON: %s", loginRec.Body.String())
	}
	var loginCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			loginCookie = c
			break
		}
	}
	if loginCookie == nil || !loginCookie.HttpOnly || !loginCookie.Secure || loginCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected Secure HttpOnly SameSite=Lax cookie, got %+v", loginCookie)
	}

	// Logout revokes session and clears cookie; replay returns 401.
	logoutReq := httptest.NewRequest("POST", "/api/auth/logout", nil)
	logoutReq.AddCookie(loginCookie)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != 200 {
		t.Fatalf("logout status=%d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	var cleared bool
	for _, c := range logoutRec.Result().Cookies() {
		if c.Name == sessionCookieName && c.MaxAge < 0 && c.HttpOnly {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("expected logout to clear %s cookie, got %+v", sessionCookieName, logoutRec.Result().Cookies())
	}
	replayReq := httptest.NewRequest("GET", "/api/auth/me", nil)
	replayReq.AddCookie(loginCookie)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != 401 {
		t.Fatalf("replaying logged-out session returned %d, want 401", replayRec.Code)
	}

	// Login again, change password -> revokes all sessions and clears cookie.
	loginReq2 := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user.Email+`","password":"InitialPass!2026"}`))
	loginReq2.Header.Set("Content-Type", "application/json")
	loginRec2 := httptest.NewRecorder()
	h.ServeHTTP(loginRec2, loginReq2)
	if loginRec2.Code != 200 {
		t.Fatalf("second login status=%d body=%s", loginRec2.Code, loginRec2.Body.String())
	}
	var cookie2 *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie2 = c
			break
		}
	}
	if cookie2 == nil {
		t.Fatalf("second login missing cookie")
	}
	cpReq := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"InitialPass!2026","new_password":"RotatedPass!2026"}`))
	cpReq.Header.Set("Content-Type", "application/json")
	cpReq.AddCookie(cookie2)
	cpRec := httptest.NewRecorder()
	h.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != 200 {
		t.Fatalf("change-password status=%d body=%s", cpRec.Code, cpRec.Body.String())
	}
	replayReq2 := httptest.NewRequest("GET", "/api/auth/me", nil)
	replayReq2.AddCookie(cookie2)
	replayRec2 := httptest.NewRecorder()
	h.ServeHTTP(replayRec2, replayReq2)
	if replayRec2.Code != 401 {
		t.Fatalf("replaying session after password change returned %d, want 401", replayRec2.Code)
	}
}

func TestMultiAccountLogoutAndSessionRevocationIsolation(t *testing.T) {
	s, h := setupAuthTestServer(t, "AdminPass!2026")

	loginWithCookie := func(username, password, remoteAddr string) *http.Cookie {
		t.Helper()
		body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login(%s) status=%d want 200; body=%s", username, rec.Code, rec.Body.String())
		}
		c := findCookie(rec.Result().Cookies(), sessionCookieName)
		if c == nil || !c.HttpOnly {
			t.Fatalf("login(%s) missing HttpOnly %s cookie", username, sessionCookieName)
		}
		return c
	}

	assertMeStatus := func(label string, c *http.Cookie, wantCode int, wantUsername string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != wantCode {
			t.Fatalf("GET /api/auth/me (%s) status=%d want %d; body=%s", label, rec.Code, wantCode, rec.Body.String())
		}
		if wantCode == http.StatusOK && wantUsername != "" {
			var resp struct {
				User struct {
					Username string `json:"username"`
				} `json:"user"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode /api/auth/me (%s): %v", label, err)
			}
			if resp.User.Username != wantUsername {
				t.Fatalf("GET /api/auth/me (%s) username=%q want %q", label, resp.User.Username, wantUsername)
			}
		}
	}

	// Admin logs in and creates two additional named users: alice (operator) and bob (reviewer).
	adminC := loginWithCookie("admin", "AdminPass!2026", "198.51.100.1:41001")

	createUser := func(username, email, role, password string) string {
		t.Helper()
		body := fmt.Sprintf(`{"username":%q,"email":%q,"display_name":%q,"role":%q,"password":%q}`,
			username, email, username, role, password)
		req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(adminC)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("createUser(%s) status=%d want 201; body=%s", username, rec.Code, rec.Body.String())
		}
		var resp struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.User.ID == "" {
			t.Fatalf("decode createUser(%s): err=%v body=%s", username, err, rec.Body.String())
		}
		return resp.User.ID
	}

	aliceID := createUser("alice_op", "alice.op@example.invalid", db.RoleOperator, "AlicePass!2026")
	bobID := createUser("bob_rev", "bob.rev@example.invalid", db.RoleReviewer, "BobPass!2026")

	// Both alice and bob log in on two devices each.
	aliceC1 := loginWithCookie("alice_op", "AlicePass!2026", "198.51.100.2:41002")
	aliceC2 := loginWithCookie("alice_op", "AlicePass!2026", "198.51.100.3:41003")
	bobC1 := loginWithCookie("bob_rev", "BobPass!2026", "198.51.100.4:41004")
	bobC2 := loginWithCookie("bob_rev", "BobPass!2026", "198.51.100.5:41005")

	// 1. Individual logout: alice logs out device 1 -> ONLY aliceC1 is invalidated.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.RemoteAddr = "198.51.100.2:41006"
	logoutReq.AddCookie(aliceC1)
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("alice logout status=%d want 200; body=%s", logoutRec.Code, logoutRec.Body.String())
	}
	assertMeStatus("aliceC1 after logout", aliceC1, http.StatusUnauthorized, "")
	assertMeStatus("aliceC2 after aliceC1 logout", aliceC2, http.StatusOK, "alice_op")
	assertMeStatus("bobC1 after aliceC1 logout", bobC1, http.StatusOK, "bob_rev")
	assertMeStatus("bobC2 after aliceC1 logout", bobC2, http.StatusOK, "bob_rev")
	assertMeStatus("adminC after aliceC1 logout", adminC, http.StatusOK, "admin")

	// 2. Non-admin role restriction: bob (reviewer) cannot revoke alice's sessions (403).
	forbidReq := httptest.NewRequest(http.MethodPost, "/api/users/"+aliceID+"/revoke-sessions", nil)
	forbidReq.AddCookie(bobC1)
	forbidRec := httptest.NewRecorder()
	h.ServeHTTP(forbidRec, forbidReq)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("reviewer revoke-sessions status=%d want 403; body=%s", forbidRec.Code, forbidRec.Body.String())
	}
	assertMeStatus("aliceC2 after forbidden revoke", aliceC2, http.StatusOK, "alice_op")

	// 3. Self password-change revocation: alice changes her password -> revokes aliceC2,
	//    while bobC1, bobC2, and adminC remain completely unaffected.
	cpReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password",
		strings.NewReader(`{"old_password":"AlicePass!2026","new_password":"AliceRotated!2026"}`))
	cpReq.Header.Set("Content-Type", "application/json")
	cpReq.RemoteAddr = "198.51.100.3:41007"
	cpReq.AddCookie(aliceC2)
	cpRec := httptest.NewRecorder()
	h.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("alice change-password status=%d want 200; body=%s", cpRec.Code, cpRec.Body.String())
	}
	assertMeStatus("aliceC2 after alice password change", aliceC2, http.StatusUnauthorized, "")
	assertMeStatus("bobC1 after alice password change", bobC1, http.StatusOK, "bob_rev")
	assertMeStatus("bobC2 after alice password change", bobC2, http.StatusOK, "bob_rev")
	assertMeStatus("adminC after alice password change", adminC, http.StatusOK, "admin")

	// Alice logs in again with her new password.
	aliceC3 := loginWithCookie("alice_op", "AliceRotated!2026", "198.51.100.6:41008")
	assertMeStatus("aliceC3 fresh login", aliceC3, http.StatusOK, "alice_op")

	// 4. Admin revoke-sessions: admin revokes bob's sessions -> both bobC1 & bobC2 are
	//    invalidated, while aliceC3 and adminC remain completely unaffected.
	revokeBobReq := httptest.NewRequest(http.MethodPost, "/api/users/"+bobID+"/revoke-sessions", nil)
	revokeBobReq.AddCookie(adminC)
	revokeBobRec := httptest.NewRecorder()
	h.ServeHTTP(revokeBobRec, revokeBobReq)
	if revokeBobRec.Code != http.StatusOK {
		t.Fatalf("admin revoke bob sessions status=%d want 200; body=%s", revokeBobRec.Code, revokeBobRec.Body.String())
	}
	assertMeStatus("bobC1 after admin revoke", bobC1, http.StatusUnauthorized, "")
	assertMeStatus("bobC2 after admin revoke", bobC2, http.StatusUnauthorized, "")
	assertMeStatus("aliceC3 after admin revoked bob", aliceC3, http.StatusOK, "alice_op")
	assertMeStatus("adminC after admin revoked bob", adminC, http.StatusOK, "admin")

	// Verify governance audit log attributes user.revoke_sessions to admin targeting bobID.
	logs, err := s.m.pg.ListGovernanceAuditLogs(20)
	if err != nil {
		t.Fatalf("ListGovernanceAuditLogs: %v", err)
	}
	foundRevokeAudit := false
	for _, entry := range logs {
		if entry.Action == "user.revoke_sessions" && entry.ResourceID == bobID && entry.ActorEmail == "admin@example.invalid" && entry.ActorRole == db.RoleAdmin {
			foundRevokeAudit = true
			break
		}
	}
	if !foundRevokeAudit {
		t.Fatalf("expected governance_audit_logs entry for user.revoke_sessions on %s by admin, got %+v", bobID, logs)
	}

	// 5. Disabled account invalidation: admin disables alice -> aliceC3 is immediately
	//    rejected and alice cannot log in, while bob (re-logged in) and admin stay active.
	bobC3 := loginWithCookie("bob_rev", "BobPass!2026", "198.51.100.7:41009")
	disableReq := httptest.NewRequest(http.MethodPatch, "/api/users/"+aliceID, strings.NewReader(`{"is_active":false}`))
	disableReq.Header.Set("Content-Type", "application/json")
	disableReq.AddCookie(adminC)
	disableRec := httptest.NewRecorder()
	h.ServeHTTP(disableRec, disableReq)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("disable alice status=%d want 200; body=%s", disableRec.Code, disableRec.Body.String())
	}
	assertMeStatus("aliceC3 after deactivate", aliceC3, http.StatusUnauthorized, "")
	assertMeStatus("bobC3 after alice deactivate", bobC3, http.StatusOK, "bob_rev")
	assertMeStatus("adminC after alice deactivate", adminC, http.StatusOK, "admin")

	disabledLoginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"alice_op","password":"AliceRotated!2026"}`))
	disabledLoginReq.Header.Set("Content-Type", "application/json")
	disabledLoginReq.RemoteAddr = "198.51.100.8:41010"
	disabledLoginRec := httptest.NewRecorder()
	h.ServeHTTP(disabledLoginRec, disabledLoginReq)
	if disabledLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled alice login status=%d want 401; body=%s", disabledLoginRec.Code, disabledLoginRec.Body.String())
	}

	// 6. Admin session list readback: GET /api/users/{id}/sessions returns persisted revoked_reason.
	fetchUserSessions := func(userID string) []db.UserSession {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/users/"+userID+"/sessions", nil)
		req.AddCookie(adminC)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/users/%s/sessions status=%d want 200; body=%s", userID, rec.Code, rec.Body.String())
		}
		var resp struct {
			Sessions []db.UserSession `json:"sessions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode GET /api/users/%s/sessions: %v; body=%s", userID, err, rec.Body.String())
		}
		return resp.Sessions
	}

	aliceSessions := fetchUserSessions(aliceID)
	aliceReasons := map[string]int{}
	for _, sess := range aliceSessions {
		if sess.RevokedAt == nil {
			t.Fatalf("expected all alice sessions revoked, got active session %+v", sess)
		}
		aliceReasons[sess.RevokedReason]++
	}
	for _, wantReason := range []string{"user_logout", "password_changed", "account_disabled"} {
		if aliceReasons[wantReason] != 1 {
			t.Fatalf("expected 1 alice session with revoked_reason=%q, got counts=%v sessions=%+v", wantReason, aliceReasons, aliceSessions)
		}
	}

	bobSessions := fetchUserSessions(bobID)
	bobAdminRevoked := 0
	bobActive := 0
	for _, sess := range bobSessions {
		if sess.RevokedAt != nil {
			if sess.RevokedReason != "admin_revoked" {
				t.Fatalf("expected revoked bob session to have revoked_reason=admin_revoked, got %+v", sess)
			}
			bobAdminRevoked++
		} else {
			if sess.RevokedReason != "" {
				t.Fatalf("expected active bob session to have empty revoked_reason, got %+v", sess)
			}
			bobActive++
		}
	}
	if bobAdminRevoked != 2 || bobActive != 1 {
		t.Fatalf("expected bob sessions to have 2 admin_revoked and 1 active, got admin_revoked=%d active=%d sessions=%+v", bobAdminRevoked, bobActive, bobSessions)
	}
}

func TestAuthLoginFailedAuditPrivacyAndAttribution(t *testing.T) {
	s, h := setupAuthTestServer(t, "AdminPlaceholder!2026")

	// Create a synthetic known account to verify wrong-password attribution and privacy.
	knownHash, err := bcrypt.GenerateFromPassword([]byte("KnownAlicePass!2026"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	knownUser, err := s.m.pg.CreateUser(
		"",
		"placeholder_alice",
		"placeholder.alice@example.invalid",
		"Placeholder Alice",
		db.RoleOperator,
		string(knownHash),
		true,
	)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
	})

	// 1. Unknown account: simulate a user accidentally typing sensitive placeholder text
	//    into the login identifier field.
	const unknownRawInput = "FAKE-SENSITIVE-SECRET-INPUT-9999"
	const unknownPassword = "fake-wrong-password-1"
	unknownPayload, err := json.Marshal(map[string]string{
		"username": unknownRawInput,
		"password": unknownPassword,
	})
	if err != nil {
		t.Fatalf("marshal unknown login payload: %v", err)
	}
	unknownReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(unknownPayload))
	unknownReq.Header.Set("Content-Type", "application/json")
	unknownReq.RemoteAddr = "198.51.100.21:42001"
	unknownRec := httptest.NewRecorder()
	h.ServeHTTP(unknownRec, unknownReq)
	if unknownRec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown account login status=%d want 401; body=%s", unknownRec.Code, unknownRec.Body.String())
	}

	// 2. Known account with wrong password: pass synthetic email with extra whitespace/casing.
	const knownRawInput = "  PLACEHOLDER.ALICE@EXAMPLE.INVALID  "
	const wrongPassword = "fake-wrong-password-2"
	knownPayload, err := json.Marshal(map[string]string{
		"username": knownRawInput,
		"password": wrongPassword,
	})
	if err != nil {
		t.Fatalf("marshal known login payload: %v", err)
	}
	knownReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(knownPayload))
	knownReq.Header.Set("Content-Type", "application/json")
	knownReq.RemoteAddr = "198.51.100.22:42002"
	knownRec := httptest.NewRecorder()
	h.ServeHTTP(knownRec, knownReq)
	if knownRec.Code != http.StatusUnauthorized {
		t.Fatalf("known account wrong-password login status=%d want 401; body=%s", knownRec.Code, knownRec.Body.String())
	}

	events, err := s.m.pg.ListAuthAuditEvents(20)
	if err != nil {
		t.Fatalf("ListAuthAuditEvents: %v", err)
	}

	var unknownEv, knownEv *db.AuthAuditEvent
	for i := range events {
		ev := &events[i]
		if ev.Event != "auth.login.failed" {
			continue
		}
		switch ev.SourceIP {
		case "198.51.100.21":
			unknownEv = ev
		case "198.51.100.22":
			knownEv = ev
		}
	}

	if unknownEv == nil {
		t.Fatalf("expected auth.login.failed event for unknown account (198.51.100.21), got %+v", events)
	}
	if unknownEv.Actor != unauthenticatedAuditActor {
		t.Fatalf("unknown account failed login actor=%q want %q", unknownEv.Actor, unauthenticatedAuditActor)
	}
	if unknownEv.Subject != "" {
		t.Fatalf("unknown account failed login subject=%q want empty string", unknownEv.Subject)
	}
	if unknownEv.Reason != "invalid_credentials" {
		t.Fatalf("unknown account failed login reason=%q want invalid_credentials", unknownEv.Reason)
	}

	if knownEv == nil {
		t.Fatalf("expected auth.login.failed event for known account (198.51.100.22), got %+v", events)
	}
	if knownEv.Actor != unauthenticatedAuditActor {
		t.Fatalf("known account wrong-password actor=%q want %q (must not attribute to account holder)", knownEv.Actor, unauthenticatedAuditActor)
	}
	if knownEv.Actor == knownUser.Email || knownEv.Actor == knownUser.Username || knownEv.Actor == knownUser.ID {
		t.Fatalf("known account wrong-password event must not be attributed to account holder: %+v", knownEv)
	}
	if knownEv.Subject != knownUser.ID {
		t.Fatalf("known account wrong-password subject=%q want internal user ID %q", knownEv.Subject, knownUser.ID)
	}
	if knownEv.Reason != "invalid_credentials" {
		t.Fatalf("known account wrong-password reason=%q want invalid_credentials", knownEv.Reason)
	}

	// Assert neither process logs nor persisted database rows contain raw login inputs,
	// account email/username, or passwords.
	forbiddenSubstrings := []string{
		unknownRawInput,
		strings.TrimSpace(knownRawInput),
		knownUser.Email,
		knownUser.Username,
		unknownPassword,
		wrongPassword,
	}

	capturedLogs := logBuf.String()
	if !strings.Contains(capturedLogs, `"event":"auth.login.failed"`) {
		t.Fatalf("expected structured auth.login.failed log entries, got %q", capturedLogs)
	}
	for _, secret := range forbiddenSubstrings {
		if strings.Contains(capturedLogs, secret) {
			t.Fatalf("process log leaked forbidden value %q: %s", secret, capturedLogs)
		}
	}

	dbBytes, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal db events: %v", err)
	}
	dbDump := string(dbBytes)
	for _, secret := range forbiddenSubstrings {
		if strings.Contains(dbDump, secret) {
			t.Fatalf("auth_audit_events database rows leaked forbidden value %q: %s", secret, dbDump)
		}
	}
}
