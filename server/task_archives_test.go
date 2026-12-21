package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("archive api", "verify 202", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}

	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":%d`, taskID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestTaskArchivePolicyBoundAtEnqueueAcrossQueuedSettingChanges(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	if err := m.pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	origInclude := m.ArchiveIncludeLLMRecords()
	t.Cleanup(func() {
		_ = m.SetArchiveIncludeLLMRecords(origInclude)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	<-s.side.done
	s.ctx = context.Background()

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	newPausedTaskWithLLMRecord := func(t *testing.T, label, secret string) (int64, string) {
		t.Helper()
		task, err := m.CreateTask("archive policy "+label, "verify queued policy binding", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		taskID, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
			_, _ = m.pg.Exec(`DELETE FROM llm_records WHERE task_id=$1`, task.ID)
			_ = m.pg.DeleteTask(taskID)
		})
		if err := m.pg.SetPaused(taskID, true); err != nil {
			t.Fatal(err)
		}
		if err := m.pg.InsertLLMRecord(&pgdb.LLMRecord{
			TaskID:       task.ID,
			Model:        "archive-policy-model",
			SessionID:    "archive-policy-session-" + label,
			Status:       "ok",
			RequestBody:  fmt.Sprintf(`{"prompt":"Authorization: Bearer %s"}`, secret),
			ResponseBody: fmt.Sprintf(`{"text":"%s"}`, secret),
		}); err != nil {
			t.Fatal(err)
		}
		return taskID, task.ID
	}

	countOnlineLLMRecords := func(t *testing.T, taskIDStr string) int {
		t.Helper()
		var n int
		if err := m.pg.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE task_id=$1`, taskIDStr).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("exclude_queued_then_global_enabled_preserves_online_llm_records", func(t *testing.T) {
		if err := m.SetArchiveIncludeLLMRecords(false); err != nil {
			t.Fatal(err)
		}
		taskID, taskIDStr := newPausedTaskWithLLMRecord(t, "exclude-to-include", "sk-ant-api03-keep-online-secret-111111")

		// Queue with confirmed exclude policy (false).
		rec := request(http.MethodPost, "/api/tasks/"+taskIDStr+"/archive", `{"include_llm_records":false}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("queue archive status=%d body=%s", rec.Code, rec.Body.String())
		}
		var queued pgdb.TaskArchive
		if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		if queued.IncludeLLMRecords {
			t.Fatalf("expected queued archive include_llm_records=false, got true")
		}

		// Flip global setting to true while the archive job is still queued.
		rec = request(http.MethodPut, "/api/settings", `{"archive_include_llm_records":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("put settings status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !m.ArchiveIncludeLLMRecords() {
			t.Fatalf("expected global archive_include_llm_records=true after PUT /api/settings")
		}

		// Execute the queued job: it must follow the queued false policy and keep online llm_records.
		if err := s.runOneTaskArchiveJob(); err != nil {
			t.Fatalf("runOneTaskArchiveJob failed: %v", err)
		}
		done, err := m.pg.GetTaskArchive(queued.ID)
		if err != nil || done == nil {
			t.Fatalf("GetTaskArchive failed: item=%+v err=%v", done, err)
		}
		if done.State != pgdb.ArchiveReady || done.IncludeLLMRecords {
			t.Fatalf("unexpected completed archive state=%s include_llm_records=%v", done.State, done.IncludeLLMRecords)
		}
		var counts map[string]int64
		if err := json.Unmarshal(done.DataCounts, &counts); err != nil {
			t.Fatal(err)
		}
		if counts["llm_records"] != 0 {
			t.Fatalf("expected archived llm_records count=0, got %d", counts["llm_records"])
		}
		if got := countOnlineLLMRecords(t, taskIDStr); got != 1 {
			t.Fatalf("queued exclude archive deleted online llm_records after global policy changed to true: count=%d, want 1", got)
		}
		if live, err := m.pg.GetTask(taskID); err != nil || live != nil {
			t.Fatalf("expected task %d to be archived, got %+v err=%v", taskID, live, err)
		}
	})

	t.Run("include_queued_then_global_disabled_redacts_and_compacts_online_llm_records", func(t *testing.T) {
		if err := m.SetArchiveIncludeLLMRecords(true); err != nil {
			t.Fatal(err)
		}
		const secret = "sk-ant-api03-redact-and-compact-222222"
		_, taskIDStr := newPausedTaskWithLLMRecord(t, "include-to-exclude", secret)

		// Queue with confirmed include policy (true).
		rec := request(http.MethodPost, "/api/tasks/"+taskIDStr+"/archive", `{"include_llm_records":true}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("queue archive status=%d body=%s", rec.Code, rec.Body.String())
		}
		var queued pgdb.TaskArchive
		if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
			t.Fatal(err)
		}
		if !queued.IncludeLLMRecords {
			t.Fatalf("expected queued archive include_llm_records=true, got false")
		}

		// Flip global setting to false while the archive job is still queued.
		rec = request(http.MethodPut, "/api/settings", `{"archive_include_llm_records":false}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("put settings status=%d body=%s", rec.Code, rec.Body.String())
		}

		// Execute the queued job: it must follow the queued true policy, redact, and compact online rows.
		if err := s.runOneTaskArchiveJob(); err != nil {
			t.Fatalf("runOneTaskArchiveJob failed: %v", err)
		}
		done, err := m.pg.GetTaskArchive(queued.ID)
		if err != nil || done == nil {
			t.Fatalf("GetTaskArchive failed: item=%+v err=%v", done, err)
		}
		if done.State != pgdb.ArchiveReady || !done.IncludeLLMRecords {
			t.Fatalf("unexpected completed archive state=%s include_llm_records=%v", done.State, done.IncludeLLMRecords)
		}
		var counts map[string]int64
		if err := json.Unmarshal(done.DataCounts, &counts); err != nil {
			t.Fatal(err)
		}
		if counts["llm_records"] != 1 {
			t.Fatalf("expected archived llm_records count=1, got %d", counts["llm_records"])
		}
		if got := countOnlineLLMRecords(t, taskIDStr); got != 0 {
			t.Fatalf("expected online llm_records to be compacted after include_llm_records=true archive, got %d", got)
		}

		// Restore and verify the archived llm_records row is present and redacted.
		if _, err := m.pg.QueueTaskArchiveRestore(queued.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.runOneTaskArchiveJob(); err != nil {
			t.Fatalf("restore runOneTaskArchiveJob failed: %v", err)
		}
		if got := countOnlineLLMRecords(t, taskIDStr); got != 1 {
			t.Fatalf("expected restored llm_records count=1, got %d", got)
		}
		var reqBody, respBody string
		if err := m.pg.QueryRow(`SELECT request_body, response_body FROM llm_records WHERE task_id=$1`, taskIDStr).Scan(&reqBody, &respBody); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(reqBody, secret) || strings.Contains(respBody, secret) {
			t.Fatalf("restored llm_records leaked secret: req=%s resp=%s", reqBody, respBody)
		}
		if !strings.Contains(reqBody, redact.Placeholder) || !strings.Contains(respBody, redact.Placeholder) {
			t.Fatalf("restored llm_records missing redaction placeholder: req=%s resp=%s", reqBody, respBody)
		}
	})

	t.Run("batch_confirmed_exclude_overrides_concurrent_global_enable", func(t *testing.T) {
		// Global setting is already true (simulating another operator flipping it between dialog open and confirm).
		if err := m.SetArchiveIncludeLLMRecords(true); err != nil {
			t.Fatal(err)
		}
		_, taskIDStr := newPausedTaskWithLLMRecord(t, "batch-exclude", "sk-ant-api03-batch-keep-333333")

		rec := request(http.MethodPost, "/api/tasks/archive/batch", fmt.Sprintf(`{"task_ids":[%q],"include_llm_records":false}`, taskIDStr))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("batch archive status=%d body=%s", rec.Code, rec.Body.String())
		}
		var batchResp struct {
			Items []archiveBatchItem `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil {
			t.Fatal(err)
		}
		if len(batchResp.Items) != 1 || !batchResp.Items[0].OK || batchResp.Items[0].Archive <= 0 {
			t.Fatalf("unexpected batch response: %+v", batchResp)
		}
		if err := s.runOneTaskArchiveJob(); err != nil {
			t.Fatalf("batch runOneTaskArchiveJob failed: %v", err)
		}
		done, err := m.pg.GetTaskArchive(batchResp.Items[0].Archive)
		if err != nil || done == nil {
			t.Fatalf("GetTaskArchive failed: item=%+v err=%v", done, err)
		}
		if done.State != pgdb.ArchiveReady || done.IncludeLLMRecords {
			t.Fatalf("expected batch archive to keep confirmed include_llm_records=false, got state=%s include=%v", done.State, done.IncludeLLMRecords)
		}
		if got := countOnlineLLMRecords(t, taskIDStr); got != 1 {
			t.Fatalf("batch confirmed exclude archive deleted online llm_records: count=%d, want 1", got)
		}
	})
}
