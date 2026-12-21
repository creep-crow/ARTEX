package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCreateTaskRejectsWhenLLMUnconfigured(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s := New(ctx, m, td, td, td)
	// Ensure no global provider is active for this test even if the shared DB has one.
	s.cfgMu.Lock()
	s.llmOn = false
	s.llmProv = nil
	s.cfgMu.Unlock()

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

func TestTaskCreateLLMReadyPreservesAgentBindingsAndExplicitChains(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s := New(ctx, m, td, td, td)
	s.cfgMu.Lock()
	s.llmOn = false
	s.llmProv = nil
	s.cfgMu.Unlock()

	// Create a valid profile with API key (not globally activated).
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
	t.Cleanup(func() {
		_ = m.pg.DeleteProfile(profileID)
	})

	// Explicit task profile chain passes even without global default.
	if !s.taskCreateLLMReady([]int64{profileID}) {
		t.Fatal("explicit profile chain should satisfy taskCreateLLMReady")
	}

	// Capture existing planner/worker bindings so we restore them cleanly.
	plannerAgent, err := m.pg.GetAgentByKey("planner")
	if err != nil || plannerAgent == nil {
		t.Fatalf("get planner agent: %v", err)
	}
	workerAgent, err := m.pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("get worker agent: %v", err)
	}
	origPlannerBinding := plannerAgent.LLMProfileID
	origWorkerBinding := workerAgent.LLMProfileID
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("planner", origPlannerBinding)
		_ = m.pg.SetAgentLLMProfile("worker", origWorkerBinding)
	})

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
