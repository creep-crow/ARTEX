package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func batchFindingReq(handler http.HandlerFunc, method, path string, payload any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(payload)
	r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func TestBatchPatchFindingStatusValidationAndAtomicity(t *testing.T) {
	s, fid1 := newRetestServer(t)
	fid2, err := s.m.pg.AddFinding(0, 0, "XSS", "batch-http-2", "medium", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM notification_events WHERE finding_id IN ($1,$2)`, fid1, fid2)
		_, _ = s.m.pg.DeleteFinding(fid2)
	})

	// Empty IDs -> 400
	w := batchFindingReq(s.batchPatchFindingStatus, http.MethodPatch, "/api/exploration/findings/batch/status", map[string]any{
		"ids":    []string{},
		"status": db.FindingFalsePositive,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty ids: status=%d body=%s", w.Code, w.Body.String())
	}

	// Invalid status -> 400 and rows unchanged
	w = batchFindingReq(s.batchPatchFindingStatus, http.MethodPatch, "/api/exploration/findings/batch/status", map[string]any{
		"ids":    []string{strconv.FormatInt(fid1, 10)},
		"status": "invalid_status",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid status: status=%d body=%s", w.Code, w.Body.String())
	}

	// Oversized batch (>200) -> 400 and rows unchanged
	tooMany := make([]int64, db.MaxFindingBatchSize+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	w = batchFindingReq(s.batchPatchFindingStatus, http.MethodPatch, "/api/exploration/findings/batch/status", map[string]any{
		"ids":    tooMany,
		"status": db.FindingFalsePositive,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized batch: status=%d body=%s", w.Code, w.Body.String())
	}

	// Verify fid1 remained pending after rejected requests
	if f, _ := s.m.pg.GetFinding(fid1); f == nil || f.Status != db.FindingPending {
		t.Fatalf("fid1 should remain pending after 400s, got %+v", f)
	}

	// Valid batch accepting mixed string and numeric IDs
	w = batchFindingReq(s.batchPatchFindingStatus, http.MethodPatch, "/api/exploration/findings/batch/status", map[string]any{
		"ids":    []any{strconv.FormatInt(fid1, 10), fid2},
		"status": db.FindingFalsePositive,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("valid batch: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Status     string   `json:"status"`
		Updated    int      `json:"updated"`
		Unchanged  int      `json:"unchanged"`
		UpdatedIDs []string `json:"updated_ids"`
		MissingIDs []string `json:"missing_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != db.FindingFalsePositive || resp.Updated != 2 || resp.Unchanged != 0 || len(resp.UpdatedIDs) != 2 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Verify notification events were created atomically
	var evCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id IN ($1,$2) AND kind='finding_status_changed'`, fid1, fid2).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 2 {
		t.Fatalf("notification events count=%d, want 2", evCount)
	}
}

func TestBatchDeleteFindingsValidationAndTransaction(t *testing.T) {
	s, _ := newRetestServer(t)

	// Empty IDs -> 400
	w := batchFindingReq(s.batchDeleteFindings, http.MethodPost, "/api/exploration/findings/batch/delete", map[string]any{
		"ids": []string{},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty ids: status=%d body=%s", w.Code, w.Body.String())
	}

	// >200 IDs -> 400
	tooMany := make([]int64, db.MaxFindingBatchSize+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	w = batchFindingReq(s.batchDeleteFindings, http.MethodPost, "/api/exploration/findings/batch/delete", map[string]any{
		"ids": tooMany,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized delete: status=%d body=%s", w.Code, w.Body.String())
	}

	// Seed task + 2 findings with originating exploration_nodes
	tk, err := s.m.pg.CreateTask("batch-delete-http", "target", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tk.ID) })

	es := s.m.pg.Exploration(tk.ExplorationID)
	n1, err := es.AddNode(db.KindFinding, map[string]any{"summary": "a", "severity": "high"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	n2, err := es.AddNode(db.KindFinding, map[string]any{"summary": "b", "severity": "low"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f1, err := s.m.pg.AddFinding(tk.ID, n1, "SSRF", "del-1", "high", "s1", "p1", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := s.m.pg.AddFinding(tk.ID, n2, "IDOR", "del-2", "low", "s2", "p2", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	w = batchFindingReq(s.batchDeleteFindings, http.MethodPost, "/api/exploration/findings/batch/delete", map[string]any{
		"ids": []string{strconv.FormatInt(f1, 10), strconv.FormatInt(f2, 10)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("valid batch delete: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Deleted    int      `json:"deleted"`
		DeletedIDs []string `json:"deleted_ids"`
		MissingIDs []string `json:"missing_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Deleted != 2 || len(resp.DeletedIDs) != 2 || len(resp.MissingIDs) != 0 {
		t.Fatalf("unexpected delete response: %+v", resp)
	}
	var remNodes int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id IN ($1,$2)`, n1, n2).Scan(&remNodes); err != nil {
		t.Fatal(err)
	}
	if remNodes != 0 {
		t.Fatalf("expected originating exploration_nodes removed, remaining=%d", remNodes)
	}
}

func TestBatchStartFindingRetestsDedupAndGuardrails(t *testing.T) {
	s, fid1 := newRetestServer(t)
	fid2, err := s.m.pg.AddFinding(0, 0, "RCE", "batch-retest-2", "critical", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		waitRetestIdle(t, s)
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid2)
		_, _ = s.m.pg.DeleteFinding(fid2)
	})

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls.Add(1)
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("retest done")}}, "end_turn", llm.Usage{}, nil
	}})

	// Empty IDs -> 400
	w := batchFindingReq(s.batchStartFindingRetests, http.MethodPost, "/api/exploration/findings/batch/retests", map[string]any{
		"ids":   []string{},
		"notes": "",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty ids: status=%d body=%s", w.Code, w.Body.String())
	}

	// >20 IDs -> 400
	tooMany := make([]int64, db.MaxFindingRetestBatchSize+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	w = batchFindingReq(s.batchStartFindingRetests, http.MethodPost, "/api/exploration/findings/batch/retests", map[string]any{
		"ids":   tooMany,
		"notes": "check patch",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized retest batch: status=%d body=%s", w.Code, w.Body.String())
	}

	// Pre-create an active retest for fid1 so batch skips fid1 and starts fid2
	if _, _, created, err := s.m.pg.CreateFindingRetest(t.Context(), fid1, "existing"); err != nil || !created {
		t.Fatalf("pre-create active retest: created=%v err=%v", created, err)
	}

	w = batchFindingReq(s.batchStartFindingRetests, http.MethodPost, "/api/exploration/findings/batch/retests", map[string]any{
		"ids":   []string{strconv.FormatInt(fid1, 10), strconv.FormatInt(fid2, 10)},
		"notes": "shared patch note",
	})
	if w.Code != http.StatusAccepted {
		t.Fatalf("batch retest: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Started    int      `json:"started"`
		Skipped    int      `json:"skipped"`
		Missing    int      `json:"missing"`
		StartedIDs []string `json:"started_ids"`
		SkippedIDs []string `json:"skipped_ids"`
		MissingIDs []string `json:"missing_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Started != 1 || resp.Skipped != 1 || resp.Missing != 0 {
		t.Fatalf("unexpected counts: %+v", resp)
	}
	if len(resp.StartedIDs) != 1 || resp.StartedIDs[0] != strconv.FormatInt(fid2, 10) {
		t.Fatalf("StartedIDs=%v, want [%d]", resp.StartedIDs, fid2)
	}
	if len(resp.SkippedIDs) != 1 || resp.SkippedIDs[0] != strconv.FormatInt(fid1, 10) {
		t.Fatalf("SkippedIDs=%v, want [%d]", resp.SkippedIDs, fid1)
	}
	waitRetestIdle(t, s)
	if calls.Load() == 0 {
		t.Fatal("expected retester conversation to run for newly started finding")
	}
}
