package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const readinessAbnormalExitEnv = "ARTEX_READINESS_ABNORMAL_EXIT_HELPER"

// createDisposableTestDB creates an isolated PostgreSQL database derived from
// the configured DSN so write tests never mutate the everyday database. If an
// isolated database cannot be provisioned, the test is skipped rather than
// falling back to the shared database.
func createDisposableTestDB(t *testing.T, prefix string) (dbName, dsn string, drop func() error) {
	t.Helper()

	baseDSN, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres DSN not configured (%v) — skipping", err)
	}
	u, err := url.Parse(baseDSN)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Skipf("isolated test database requires postgres:// DSN (%v) — skipping", err)
	}

	adminURL := *u
	adminURL.Path = "/postgres"
	adminQuery := adminURL.Query()
	adminQuery.Del("search_path")
	adminURL.RawQuery = adminQuery.Encode()

	adminConn, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Skipf("open postgres admin connection (%v) — skipping", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Skipf("ping postgres admin connection (%v) — skipping", err)
	}

	dbName = fmt.Sprintf("%s_%d_%d", prefix, os.Getpid(), time.Now().UnixNano())
	if _, err := adminConn.Exec(`CREATE DATABASE ` + dbName); err != nil {
		_ = adminConn.Close()
		t.Skipf("cannot create disposable test database %s (%v) — skipping to avoid mutating shared DB", dbName, err)
	}

	tempURL := *u
	tempURL.Path = "/" + dbName
	tempQuery := tempURL.Query()
	tempQuery.Del("search_path")
	tempURL.RawQuery = tempQuery.Encode()

	var once sync.Once
	var dropErr error
	drop = func() error {
		once.Do(func() {
			defer func() {
				if cerr := adminConn.Close(); cerr != nil && dropErr == nil {
					dropErr = fmt.Errorf("close admin conn for %s: %w", dbName, cerr)
				}
			}()
			if _, err := adminConn.Exec(`DROP DATABASE IF EXISTS ` + dbName + ` WITH (FORCE)`); err != nil {
				dropErr = fmt.Errorf("drop disposable database %s: %w", dbName, err)
			}
		})
		return dropErr
	}

	return dbName, tempURL.String(), drop
}

// newIsolatedReadinessManager provisions a disposable PostgreSQL database,
// points ARTEX_PG_DSN at it for the duration of the test, and opens a Manager
// against that isolated database. Cleanup runs in LIFO order:
// manager close -> DROP DATABASE (reporting any failure).
func newIsolatedReadinessManager(t *testing.T, prefix string) (*Manager, string) {
	t.Helper()

	dbName, tempDSN, drop := createDisposableTestDB(t, prefix)
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("%v", err)
		}
	})

	t.Setenv("ARTEX_PG_DSN", tempDSN)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager on disposable DB %s: %v", dbName, err)
	}
	t.Cleanup(func() {
		m.Close()
	})
	return m, dbName
}

func dropDisposableTestDBByName(t *testing.T, baseDSN, dbName string) {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Errorf("parse DSN to drop %s: %v", dbName, err)
		return
	}
	adminURL := *u
	adminURL.Path = "/postgres"
	adminQuery := adminURL.Query()
	adminQuery.Del("search_path")
	adminURL.RawQuery = adminQuery.Encode()

	adminConn, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Errorf("open admin conn to drop %s: %v", dbName, err)
		return
	}
	defer func() {
		if cerr := adminConn.Close(); cerr != nil {
			t.Errorf("close admin conn after dropping %s: %v", dbName, cerr)
		}
	}()
	if _, err := adminConn.Exec(`DROP DATABASE IF EXISTS ` + dbName + ` WITH (FORCE)`); err != nil {
		t.Errorf("drop leaked disposable database %s: %v", dbName, err)
	}
}

func withEnvOverrides(base []string, kv ...string) []string {
	overrides := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		overrides[kv[i]] = kv[i+1]
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, entry)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, kv[i]+"="+kv[i+1])
	}
	return out
}

func TestCreateTaskRejectsWhenLLMUnconfigured(t *testing.T) {
	m, _ := newIsolatedReadinessManager(t, "artex_rdy_unconf")

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s := New(ctx, m, td, td, td)

	beforeTasks := len(m.List())

	body := bytes.NewBufferString(`{"description":"unconfigured smoke","goal":"test guard","llm_profile_ids":[]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", body)
	rec := httptest.NewRecorder()
	s.createTask(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	errMsg, _ := resp["error"].(string)
	if !strings.Contains(errMsg, "LLM") {
		t.Fatalf("error message %q should point user to LLM setup", errMsg)
	}
	if afterTasks := len(m.List()); afterTasks != beforeTasks {
		t.Fatalf("expected no task created, before=%d after=%d", beforeTasks, afterTasks)
	}
}

func exerciseTaskCreateLLMReady(t *testing.T, m *Manager, s *Server) {
	t.Helper()

	// Create a valid profile with API key (not globally activated) inside the disposable DB.
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "agent-bound-test",
		Format:  "openai",
		BaseURL: "https://example.invalid/v1",
		Model:   "gpt-4o-mini",
		APIKey:  "sk-test-readiness-key",
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}

	// Explicit task profile chain passes even without global default.
	if !s.taskCreateLLMReady([]int64{profileID}) {
		t.Fatal("explicit profile chain should satisfy taskCreateLLMReady")
	}

	// Clear both bindings -> should not be ready with empty chain.
	if err := m.pg.SetAgentLLMProfile("planner", nil); err != nil {
		t.Fatalf("clear planner binding: %v", err)
	}
	if err := m.pg.SetAgentLLMProfile("worker", nil); err != nil {
		t.Fatalf("clear worker binding: %v", err)
	}
	if s.taskCreateLLMReady(nil) {
		t.Fatal("expected not ready when neither global nor agent bindings exist")
	}

	// Bind only planner -> still not ready (worker has no provider).
	if err := m.pg.SetAgentLLMProfile("planner", &profileID); err != nil {
		t.Fatalf("bind planner: %v", err)
	}
	if s.taskCreateLLMReady(nil) {
		t.Fatal("expected not ready when only planner is bound without global default")
	}

	// Bind both planner and worker -> ready without global default!
	if err := m.pg.SetAgentLLMProfile("worker", &profileID); err != nil {
		t.Fatalf("bind worker: %v", err)
	}
	if !s.taskCreateLLMReady(nil) {
		t.Fatal("expected ready when both planner and worker have valid agent bindings")
	}

	// Clear bindings again, enable global provider -> ready!
	if err := m.pg.SetAgentLLMProfile("planner", nil); err != nil {
		t.Fatalf("clear planner binding: %v", err)
	}
	if err := m.pg.SetAgentLLMProfile("worker", nil); err != nil {
		t.Fatalf("clear worker binding: %v", err)
	}
	s.cfgMu.Lock()
	s.llmOn = true
	s.llmProv = &scriptedLLMProvider{err: errors.New("test stub")}
	s.cfgMu.Unlock()
	if !s.taskCreateLLMReady(nil) {
		t.Fatal("expected ready when global provider is active")
	}
}

func TestTaskCreateLLMReadyPreservesAgentBindingsAndExplicitChains(t *testing.T) {
	m, _ := newIsolatedReadinessManager(t, "artex_rdy_bind")

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s := New(ctx, m, td, td, td)
	exerciseTaskCreateLLMReady(t, m, s)
}

func TestTaskCreateReadinessIsolationPreservesExistingConfig(t *testing.T) {
	// Provision a synthetic "everyday" DB so this verification test also never
	// mutates the caller's configured database.
	_, origDSN, dropOrig := createDisposableTestDB(t, "artex_rdy_orig")
	t.Cleanup(func() {
		if err := dropOrig(); err != nil {
			t.Errorf("%v", err)
		}
	})

	origDB, err := db.Open(origDSN)
	if err != nil {
		t.Fatalf("open synthetic everyday DB: %v", err)
	}
	t.Cleanup(func() {
		if err := origDB.Close(); err != nil {
			t.Errorf("close synthetic everyday DB: %v", err)
		}
	})

	// Seed synthetic existing LLM profile + planner/worker bindings.
	origProfileID, err := origDB.SaveProfile(&db.LLMProfile{
		Name:    "synthetic-everyday-profile",
		Format:  "openai",
		BaseURL: "https://everyday.example.invalid/v1",
		Model:   "gpt-4o",
		APIKey:  "sk-everyday-sentinel",
	})
	if err != nil {
		t.Fatalf("seed synthetic profile: %v", err)
	}
	if err := origDB.SetActiveProfile(origProfileID); err != nil {
		t.Fatalf("activate synthetic profile: %v", err)
	}
	if err := origDB.SetAgentLLMProfile("planner", &origProfileID); err != nil {
		t.Fatalf("bind synthetic planner: %v", err)
	}
	if err := origDB.SetAgentLLMProfile("worker", &origProfileID); err != nil {
		t.Fatalf("bind synthetic worker: %v", err)
	}

	assertOrigConfigIntact := func(stage string) {
		t.Helper()
		profiles, err := origDB.ListProfiles()
		if err != nil {
			t.Fatalf("%s: list profiles: %v", stage, err)
		}
		if len(profiles) != 1 || profiles[0].ID != origProfileID || profiles[0].Name != "synthetic-everyday-profile" || !profiles[0].IsDefault {
			t.Fatalf("%s: unexpected profiles in everyday DB: %+v", stage, profiles)
		}
		for _, key := range []string{"planner", "worker"} {
			ag, err := origDB.GetAgentByKey(key)
			if err != nil || ag == nil {
				t.Fatalf("%s: get agent %s: %v", stage, key, err)
			}
			if ag.LLMProfileID == nil || *ag.LLMProfileID != origProfileID {
				t.Fatalf("%s: agent %s llm_profile_id = %v, want %d", stage, key, ag.LLMProfileID, origProfileID)
			}
		}
	}

	assertOrigConfigIntact("before")

	// Point ARTEX_PG_DSN at the synthetic everyday DB so readiness tests must
	// isolate themselves from it rather than mutating it in place.
	t.Setenv("ARTEX_PG_DSN", origDSN)

	t.Run("normal_run", func(t *testing.T) {
		m, _ := newIsolatedReadinessManager(t, "artex_rdy_norm")
		td := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		s := New(ctx, m, td, td, td)
		exerciseTaskCreateLLMReady(t, m, s)
	})
	assertOrigConfigIntact("after normal run")

	t.Run("abnormal_exit", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestTaskCreateReadinessAbnormalExitHelper$")
		cmd.Env = withEnvOverrides(os.Environ(),
			"ARTEX_PG_DSN", origDSN,
			readinessAbnormalExitEnv, "1",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected abnormal exit helper to fail, but exited 0:\n%s", out)
		}

		var leakedDB string
		for line := range strings.SplitSeq(string(out), "\n") {
			if name, ok := strings.CutPrefix(strings.TrimSpace(line), "DISPOSABLE_DB="); ok && name != "" {
				leakedDB = name
				break
			}
		}
		if leakedDB == "" {
			t.Fatalf("abnormal exit helper did not report disposable DB name:\n%s", out)
		}
		t.Cleanup(func() {
			dropDisposableTestDBByName(t, origDSN, leakedDB)
		})
	})
	assertOrigConfigIntact("after abnormal exit")
}

func TestTaskCreateReadinessAbnormalExitHelper(t *testing.T) {
	if os.Getenv(readinessAbnormalExitEnv) != "1" {
		return
	}

	m, dbName := newIsolatedReadinessManager(t, "artex_rdy_crash")
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "crash-helper-profile",
		Format:  "openai",
		BaseURL: "https://crash.example.invalid/v1",
		Model:   "gpt-4o-mini",
		APIKey:  "sk-crash-helper",
	})
	if err != nil {
		t.Fatalf("save profile in crash helper: %v", err)
	}
	if err := m.pg.SetAgentLLMProfile("planner", nil); err != nil {
		t.Fatalf("clear planner in crash helper: %v", err)
	}
	if err := m.pg.SetAgentLLMProfile("worker", &profileID); err != nil {
		t.Fatalf("bind worker in crash helper: %v", err)
	}

	fmt.Printf("DISPOSABLE_DB=%s\n", dbName)
	// Exit abruptly without running t.Cleanup or defers to simulate a crash.
	os.Exit(42)
}
