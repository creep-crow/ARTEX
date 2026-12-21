package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestPGUsageStatsLoadsArchivedTaskAggregatesOncePerRequest(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	suffix := fmt.Sprintf("pg-usage-%d", time.Now().UnixNano())
	profileName := "prof-" + suffix
	taskID := "task-" + suffix
	today := time.Now().UTC().Format("2006-01-02")

	if err := m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:       taskID,
		Worker:       "worker",
		Model:        "gpt-test",
		ProfileName:  profileName,
		InputTokens:  60,
		OutputTokens: 30,
		CacheRead:    12,
		CacheWrite:   4,
		Status:       "ok",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, taskID)
	}()

	archTask, err := m.pg.CreateTask("arch-"+suffix, "pg usage stats test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	archiveTaskID := archTask.ID
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id = $1`, archiveTaskID)
		_ = m.pg.DeleteTask(archiveTaskID)
	}()
	if _, err := m.pg.Exec(`UPDATE tasks SET archived_at = now() WHERE id = $1`, archiveTaskID); err != nil {
		t.Fatal(err)
	}

	aggRaw, err := json.Marshal(map[string]any{
		"token_profiles": []db.ProfileUsage{{
			ProfileName:      profileName,
			Calls:            1,
			Tasks:            1,
			InputTokens:      20,
			OutputTokens:     10,
			CacheReadTokens:  3,
			CacheWriteTokens: 1,
		}},
		"token_daily": []db.ProfileDayUsage{{
			ProfileName:     profileName,
			Date:            today,
			InputTokens:     20,
			OutputTokens:    10,
			CacheReadTokens: 3,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`
INSERT INTO task_archives (
	task_id, state, phase, progress, format_version, archive_path,
	task_name, task_description, task_goal, original_status,
	data_counts, aggregate_stats, archived_at
) VALUES ($1, 'ready', 'done', 100, $2, '/tmp/test.tar.zst',
	$3, '', '', 'completed', '{}'::jsonb, $4::jsonb, now())`,
		archiveTaskID, db.TaskArchiveFormatVersion, "arch-"+suffix, string(aggRaw)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/tokens/usage?days=30", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	before := db.ArchivedTaskAggregatesLoadCount()
	s.Handler().ServeHTTP(rec, req)
	loads := db.ArchivedTaskAggregatesLoadCount() - before

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/tokens/usage status=%d body=%s", rec.Code, rec.Body.String())
	}
	if loads != 1 {
		t.Fatalf("archivedTaskAggregates loads=%d per GET /api/tokens/usage, want 1", loads)
	}

	var resp struct {
		ByProfile []db.ProfileUsage    `json:"by_profile"`
		Daily     []db.ProfileDayUsage `json:"daily"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	var foundProfile bool
	for _, p := range resp.ByProfile {
		if p.ProfileName == profileName {
			foundProfile = true
			if p.InputTokens != 80 || p.OutputTokens != 40 || p.CacheReadTokens != 15 || p.CacheWriteTokens != 5 {
				t.Fatalf("unexpected profile usage: %+v", p)
			}
		}
	}
	if !foundProfile {
		t.Fatalf("profile %q missing in response: %+v", profileName, resp.ByProfile)
	}

	var foundDay bool
	for _, d := range resp.Daily {
		if d.ProfileName == profileName && d.Date == today {
			foundDay = true
			if d.InputTokens != 80 || d.OutputTokens != 40 || d.CacheReadTokens != 15 {
				t.Fatalf("unexpected daily usage: %+v", d)
			}
		}
	}
	if !foundDay {
		t.Fatalf("daily bucket (%q, %q) missing in response: %+v", profileName, today, resp.Daily)
	}
}
