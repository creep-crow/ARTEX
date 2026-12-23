package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func queryAuditEventsHTTP(t *testing.T, h http.Handler, token string, params map[string]string) ([]db.GovernanceAuditEvent, int) {
	t.Helper()
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	rec := doAuthJSON(t, h, token, http.MethodGet, "/api/governance/audit-events?"+q.Encode(), nil)
	if rec.Code != 200 {
		t.Fatalf("GET /api/governance/audit-events failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Events []db.GovernanceAuditEvent `json:"events"`
		Total  int                       `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.Events, resp.Total
}

func TestTaskAndIntentControlAuditEventsHTTP(t *testing.T) {
	s, h := newRBACTestServer(t)
	pg := s.m.pg

	opTok, opUser := testAuthToken(t, s, db.RoleOperator)
	revTok, _ := testAuthToken(t, s, db.RoleReviewer)
	opActor := Actor{ID: opUser.ID, Username: opUser.Username, Email: opUser.Email, Role: opUser.Role}.Label()

	// Configure authoritative agent resolver so resume/rerun admission succeeds
	// cleanly without starting external LLM calls.
	planner, worker := new(agent.Planner), new(agent.Worker)
	s.engine.SetAuthoritativeAgentResolver(func(_ *Task) (*agent.Planner, *agent.Worker) {
		return planner, worker
	})

	task1, err := s.m.CreateTask("audit task 1", "verify control audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task2, err := s.m.CreateTask("audit task 2", "verify batch audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskDone, err := s.m.CreateTask("audit task done", "terminal conflict item", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetTaskStatus(taskDone.ID, "done"); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("injected governance_audit_events write failure")
	t.Cleanup(func() { pg.SetAuditWriteHook(nil) })

	// 1. POST /api/tasks/{id}/control: pause rollback on audit failure -> HTTP 500 + DB & in-memory consistent.
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec := doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/"+task1.ID+"/control", map[string]any{
		"action": "pause",
		"reason": "maintenance window",
	})
	if rec.Code != 500 {
		t.Fatalf("pause with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if task1.lifecycleSnapshot().Paused || s.engine.IsPaused(task1.ID) {
		t.Fatalf("expected task1 pause rolled back in memory and engine, lifecycle=%+v enginePaused=%v",
			task1.lifecycleSnapshot(), s.engine.IsPaused(task1.ID))
	}
	var dbPaused bool
	if err := pg.QueryRow(`SELECT paused FROM tasks WHERE id=$1`, task1.ID).Scan(&dbPaused); err != nil || dbPaused {
		t.Fatalf("expected DB paused=false after rollback, got paused=%v err=%v", dbPaused, err)
	}

	// Clear hook: pause commits and writes attributed audit event.
	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/"+task1.ID+"/control", map[string]any{
		"action": "pause",
		"reason": "maintenance window",
	})
	if rec.Code != 200 {
		t.Fatalf("pause task1 = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Resume rollback on audit failure -> HTTP 500 + stays paused.
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/"+task1.ID+"/control", map[string]any{
		"action": "resume",
		"reason": "window closed",
	})
	if rec.Code != 500 {
		t.Fatalf("resume with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if !task1.lifecycleSnapshot().Paused {
		t.Fatalf("expected task1 to remain paused after resume rollback")
	}

	// Clear hook: resume commits.
	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/"+task1.ID+"/control", map[string]any{
		"action": "resume",
		"reason": "window closed",
	})
	if rec.Code != 200 {
		t.Fatalf("resume task1 = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	events, total := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "task",
		"resource_id":   task1.ID,
		"actor":         opActor,
		"from":          time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
	})
	if total != 2 || len(events) != 2 {
		t.Fatalf("expected 2 task control audit events, got total=%d len=%d", total, len(events))
	}
	if events[0].Action != "task.resumed" || events[0].Actor != opActor || events[0].ActorRole != db.RoleOperator || events[0].Reason != "window closed" {
		t.Fatalf("unexpected task.resumed audit event: %+v", events[0])
	}
	if events[1].Action != "task.paused" || events[1].Actor != opActor || events[1].ActorRole != db.RoleOperator || events[1].Reason != "maintenance window" {
		t.Fatalf("unexpected task.paused audit event: %+v", events[1])
	}

	// 2. POST /api/tasks/control/batch: partial failure skips audit for failed items, writes batch metadata for succeeded items.
	rec = doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/control/batch", map[string]any{
		"task_ids": []string{"not-a-number", "999999", taskDone.ID, task1.ID, task2.ID},
		"action":   "pause",
		"reason":   "batch pause drill",
	})
	if rec.Code != 200 {
		t.Fatalf("batch pause = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var batchResp struct {
		Items []batchControlItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if len(batchResp.Items) != 5 || batchResp.Items[0].OK || batchResp.Items[1].OK || batchResp.Items[2].OK || !batchResp.Items[3].OK || !batchResp.Items[4].OK {
		t.Fatalf("unexpected batch items: %+v", batchResp.Items)
	}
	// Verify no audit row for failed terminal taskDone.
	_, doneTotal := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "task",
		"resource_id":   taskDone.ID,
	})
	if doneTotal != 0 {
		t.Fatalf("expected 0 audit events for rejected batch task %s, got %d", taskDone.ID, doneTotal)
	}
	// Verify both succeeded tasks share the same batch_id.
	t1BatchEvs, _ := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "task",
		"resource_id":   task1.ID,
		"action":        "task.paused",
	})
	t2BatchEvs, _ := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "task",
		"resource_id":   task2.ID,
		"action":        "task.paused",
	})
	if len(t1BatchEvs) == 0 || len(t2BatchEvs) == 0 {
		t.Fatalf("missing batch audit events: t1=%d t2=%d", len(t1BatchEvs), len(t2BatchEvs))
	}
	var snap1, snap2 map[string]any
	_ = json.Unmarshal(t1BatchEvs[0].AfterSnapshot, &snap1)
	_ = json.Unmarshal(t2BatchEvs[0].AfterSnapshot, &snap2)
	if snap1["batch_id"] == nil || snap1["batch_id"] == "" || snap1["batch_id"] != snap2["batch_id"] {
		t.Fatalf("expected matching non-empty batch_id in after_snapshot, got snap1=%v snap2=%v", snap1, snap2)
	}

	// Batch audit write failure -> HTTP 500 and rollback.
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, "/api/tasks/control/batch", map[string]any{
		"task_ids": []string{task2.ID},
		"action":   "resume",
		"reason":   "should rollback",
	})
	if rec.Code != 500 {
		t.Fatalf("batch resume with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if !task2.lifecycleSnapshot().Paused {
		t.Fatalf("expected task2 to remain paused after batch audit rollback")
	}
	pg.SetAuditWriteHook(nil)

	// 3. POST /api/tasks/{id}/intents/{iid}/control: pause (via ControlWork), resume, soft-cancel, hard-cancel.
	runIntentID, err := task1.Store.AddIntent(map[string]any{"summary": "running intent for pause"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task1.Store.SetIntentState(runIntentID, "running"); err != nil {
		t.Fatal(err)
	}
	// Simulate active worker goroutine settling via detachWorkWithAudit + transitionIntentStateAudited.
	startFakeWorker := func(iid int64) {
		wCtx, wCancel := context.WithCancelCause(context.Background())
		s.engine.registerWork(iid, wCancel)
		go func() {
			<-wCtx.Done()
			action, pauseAudit, complete := s.engine.detachWorkWithAudit(iid)
			var settleErr error
			if action == "pause" {
				settleErr = transitionIntentStateAudited(context.Background(), task1.Store, task1.ID, iid, "running", "paused", "intent.paused", pauseAudit)
			}
			complete(settleErr)
		}()
	}

	// Intent pause rollback on audit failure -> HTTP 500 + DB stays running.
	startFakeWorker(runIntentID)
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, runIntentID), map[string]any{
		"action": "pause",
		"reason": "pause running intent",
	})
	if rec.Code != 500 {
		t.Fatalf("intent pause with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if n, err := task1.Store.GetNode(runIntentID); err != nil || n == nil || n.State != "running" {
		t.Fatalf("expected intent state rolled back to running, got n=%+v err=%v", n, err)
	}

	// Intent pause commit -> HTTP 200 + intent.paused audit row.
	pg.SetAuditWriteHook(nil)
	startFakeWorker(runIntentID)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, runIntentID), map[string]any{
		"action": "pause",
		"reason": "pause running intent",
	})
	if rec.Code != 200 {
		t.Fatalf("intent pause = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Intent resume rollback -> HTTP 500 + stays paused.
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, runIntentID), map[string]any{
		"action": "resume",
		"reason": "resume paused intent",
	})
	if rec.Code != 500 {
		t.Fatalf("intent resume with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if n, err := task1.Store.GetNode(runIntentID); err != nil || n == nil || n.State != "paused" {
		t.Fatalf("expected intent state rolled back to paused, got n=%+v err=%v", n, err)
	}

	// Intent resume commit -> HTTP 200.
	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, runIntentID), map[string]any{
		"action": "resume",
		"reason": "resume paused intent",
	})
	if rec.Code != 200 {
		t.Fatalf("intent resume = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Intent soft-cancel commit -> HTTP 200 + intent.cancelled audit row.
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, runIntentID), map[string]any{
		"action": "cancel",
		"mode":   "soft",
		"reason": "superseded direction",
	})
	if rec.Code != 200 {
		t.Fatalf("intent soft cancel = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Intent hard-cancel with exclusive child fact: rollback on hook, then commit with summary + IntentCleanup.
	hardID, err := task1.Store.AddIntent(map[string]any{"summary": "sensitive branch to purge"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	childFactID, err := task1.Store.AddNode(db.KindFact, map[string]any{"summary": "exclusive child fact"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task1.Store.Link(hardID, db.RelYields, childFactID); err != nil {
		t.Fatal(err)
	}

	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, hardID), map[string]any{
		"action": "cancel",
		"mode":   "hard",
		"reason": "purge out-of-scope branch",
	})
	if rec.Code != 500 {
		t.Fatalf("intent hard cancel with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if n, err := task1.Store.GetNode(hardID); err != nil || n == nil {
		t.Fatalf("expected hard cancel rolled back, got n=%+v err=%v", n, err)
	}

	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/control", task1.ID, hardID), map[string]any{
		"action": "cancel",
		"mode":   "hard",
		"reason": "purge out-of-scope branch",
	})
	if rec.Code != 200 {
		t.Fatalf("intent hard cancel = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	hardEvs, hardTotal := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "intent",
		"resource_id":   strconv.FormatInt(hardID, 10),
		"action":        "intent.hard_cancelled",
	})
	if hardTotal != 1 || len(hardEvs) != 1 {
		t.Fatalf("expected 1 intent.hard_cancelled event, got total=%d len=%d", hardTotal, len(hardEvs))
	}
	if hardEvs[0].Actor != opActor || hardEvs[0].ActorRole != db.RoleOperator || hardEvs[0].Reason != "purge out-of-scope branch" {
		t.Fatalf("unexpected hard cancel attribution: %+v", hardEvs[0])
	}
	var hardAfter struct {
		Summary string           `json:"summary"`
		Mode    string           `json:"mode"`
		Reason  string           `json:"reason"`
		Cleanup db.IntentCleanup `json:"cleanup"`
	}
	if err := json.Unmarshal(hardEvs[0].AfterSnapshot, &hardAfter); err != nil {
		t.Fatal(err)
	}
	if hardAfter.Summary != "sensitive branch to purge" || hardAfter.Mode != "hard" || hardAfter.Reason != "purge out-of-scope branch" || hardAfter.Cleanup.Intents != 1 || hardAfter.Cleanup.Facts != 1 {
		t.Fatalf("unexpected hard cancel snapshot: %+v", hardAfter)
	}

	// 4. POST /api/tasks/{id}/intents/{iid}/rerun: rollback on hook, then commit.
	blk1, err := task1.Store.AddIntent(map[string]any{"summary": "retryable blocked intent 1"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task1.Store.SetIntentState(blk1, "blocked"); err != nil {
		t.Fatal(err)
	}
	blk2, err := task1.Store.AddIntent(map[string]any{"summary": "retryable blocked intent 2"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task1.Store.SetIntentState(blk2, "blocked"); err != nil {
		t.Fatal(err)
	}

	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/rerun", task1.ID, blk1), map[string]any{
		"reason": "transient network outage resolved",
	})
	if rec.Code != 500 {
		t.Fatalf("rerunIntent with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if n, err := task1.Store.GetNode(blk1); err != nil || n == nil || n.State != "blocked" {
		t.Fatalf("expected blk1 rolled back to blocked, got n=%+v err=%v", n, err)
	}

	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/%d/rerun", task1.ID, blk1), map[string]any{
		"reason": "transient network outage resolved",
	})
	if rec.Code != 200 {
		t.Fatalf("rerunIntent = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	rerunEvs, rerunTotal := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "intent",
		"resource_id":   strconv.FormatInt(blk1, 10),
		"action":        "intent.rerun",
	})
	if rerunTotal != 1 || len(rerunEvs) != 1 || rerunEvs[0].Actor != opActor || rerunEvs[0].Reason != "transient network outage resolved" {
		t.Fatalf("unexpected intent.rerun audit event: total=%d evs=%+v", rerunTotal, rerunEvs)
	}

	// 5. POST /api/tasks/{id}/intents/rerun-blocked: rollback on hook, then commit.
	pg.SetAuditWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditEvent) error { return boom })
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/rerun-blocked", task1.ID), map[string]any{
		"reason": "LLM quota restored",
	})
	if rec.Code != 500 {
		t.Fatalf("rerunBlocked with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if n, err := task1.Store.GetNode(blk2); err != nil || n == nil || n.State != "blocked" {
		t.Fatalf("expected blk2 rolled back to blocked, got n=%+v err=%v", n, err)
	}

	pg.SetAuditWriteHook(nil)
	rec = doAuthJSON(t, h, opTok, http.MethodPost, fmt.Sprintf("/api/tasks/%s/intents/rerun-blocked", task1.ID), map[string]any{
		"reason": "LLM quota restored",
	})
	if rec.Code != 200 {
		t.Fatalf("rerunBlocked = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	rerunBlockedEvs, rbTotal := queryAuditEventsHTTP(t, h, revTok, map[string]string{
		"resource_type": "task",
		"resource_id":   task1.ID,
		"action":        "intent.rerun_blocked",
	})
	if rbTotal != 1 || len(rerunBlockedEvs) != 1 || rerunBlockedEvs[0].Actor != opActor || rerunBlockedEvs[0].Reason != "LLM quota restored" {
		t.Fatalf("unexpected intent.rerun_blocked audit event: total=%d evs=%+v", rbTotal, rerunBlockedEvs)
	}
}

func TestInterceptDecideTransactionalAuditRollbackHTTP(t *testing.T) {
	s, h := newRBACTestServer(t)
	pg := s.m.pg
	revTok, revUser := testAuthToken(t, s, db.RoleReviewer)

	t.Cleanup(func() { pg.SetGovernanceAuditLogWriteHook(nil) })

	// Launch a real HandleAsk waiter so an in-memory approval channel is registered.
	askCtx, askCancel := context.WithCancel(context.Background())
	defer askCancel()
	waiterResult := make(chan bool, 1)
	go func() {
		waiterResult <- s.m.interceptor.HandleAsk(
			askCtx,
			0,
			intercept.Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 30, Message: "requires human approval"},
			"Bash",
			[]byte(`{"command":"whoami"}`),
		)
	}()

	// Wait for the pending row to be inserted by HandleAsk.
	var pendingID int64
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		err := pg.QueryRow(`SELECT id FROM intercept_pending WHERE status='pending' ORDER BY id DESC LIMIT 1`).Scan(&pendingID)
		if err == nil && pendingID > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pendingID == 0 {
		t.Fatal("timed out waiting for HandleAsk to insert intercept_pending row")
	}

	// Inject audit write failure: must return HTTP 500, leave row pending, and NOT wake waiter.
	boom := errors.New("injected governance_audit_logs write error")
	pg.SetGovernanceAuditLogWriteHook(func(_ *sql.Tx, _ db.GovernanceAuditLogInput) error { return boom })

	rec := doAuthJSON(t, h, revTok, http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), map[string]any{
		"decision":  "allowed",
		"rationale": "approved diagnostic command",
	})
	if rec.Code != 500 {
		t.Fatalf("interceptDecide with audit hook = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	detail, err := pg.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Status != "pending" {
		t.Fatalf("expected intercept_pending to remain pending after rollback, got detail=%+v err=%v", detail, err)
	}
	select {
	case v := <-waiterResult:
		t.Fatalf("expected approval waiter NOT to be resolved on audit rollback, but got %v", v)
	case <-time.After(50 * time.Millisecond):
	}

	// Clear hook: retry succeeds with HTTP 200, commits audit log, and wakes the waiter.
	pg.SetGovernanceAuditLogWriteHook(nil)
	rec = doAuthJSON(t, h, revTok, http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), map[string]any{
		"decision":  "allowed",
		"rationale": "approved diagnostic command",
	})
	if rec.Code != 200 {
		t.Fatalf("interceptDecide after clearing hook = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	select {
	case allowed := <-waiterResult:
		if !allowed {
			t.Fatal("expected waiter to resolve with allowed=true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for approval waiter to resolve after commit")
	}
	var auditCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM governance_audit_logs WHERE actor_id=$1 AND actor_email=$2 AND actor_role=$3 AND action='approval.allowed' AND resource_type='intercept_pending' AND resource_id=$4`,
		revUser.ID, revUser.Email, revUser.Role, strconv.FormatInt(pendingID, 10)).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 governance_audit_logs row for approval.allowed, got %d", auditCount)
	}
}
