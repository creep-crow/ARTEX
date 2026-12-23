package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

func TestExplorationIntentControlAuditedAndFailClosed(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()

	expID, err := d.CreateExploration("audit intent control", "verify transactional intent audit")
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(expID)
	taskID := "42"
	audit := GovernanceAuditInput{
		Actor:     "op.alice@example.invalid",
		ActorRole: RoleOperator,
		Reason:    "operator governance action",
	}

	// 1. CompareAndSetIntentStateAudited (pause + resume) happy path and rollback.
	intentID := mustIntent(t, es, "probe auth endpoint")
	if err := es.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("injected audit write failure")
	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	t.Cleanup(func() { d.SetAuditWriteHook(nil) })

	changed, err := es.CompareAndSetIntentStateAudited(ctx, intentID, "running", "paused", taskID, "intent.paused", &audit)
	if !errors.Is(err, boom) || !errors.Is(err, ErrAuditWriteFailed) || changed {
		t.Fatalf("pause with hook: changed=%v err=%v, want false and boom/ErrAuditWriteFailed", changed, err)
	}
	node, err := es.GetNode(intentID)
	if err != nil || node == nil || node.State != "running" {
		t.Fatalf("expected intent state rolled back to running, got node=%+v err=%v", node, err)
	}

	d.SetAuditWriteHook(nil)
	changed, err = es.CompareAndSetIntentStateAudited(ctx, intentID, "running", "paused", taskID, "intent.paused", &audit)
	if err != nil || !changed {
		t.Fatalf("pause commit failed: changed=%v err=%v", changed, err)
	}
	changed, err = es.CompareAndSetIntentStateAudited(ctx, intentID, "paused", "open", taskID, "intent.resumed", &audit)
	if err != nil || !changed {
		t.Fatalf("resume commit failed: changed=%v err=%v", changed, err)
	}

	events, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intent",
		ResourceID:   strconv.FormatInt(intentID, 10),
	})
	if err != nil || total != 2 || len(events) != 2 {
		t.Fatalf("expected 2 intent pause/resume audit events, got total=%d len=%d err=%v", total, len(events), err)
	}
	if events[0].Action != "intent.resumed" || events[1].Action != "intent.paused" {
		t.Fatalf("unexpected action order: %q, %q", events[0].Action, events[1].Action)
	}

	// 2. SoftDeleteIntentAudited rollback and commit.
	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	if _, err := es.SoftDeleteIntentAudited(ctx, intentID, taskID, "out of scope", &audit); !errors.Is(err, boom) {
		t.Fatalf("soft delete with hook: err=%v, want boom", err)
	}
	node, err = es.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("expected soft delete rolled back to open, got node=%+v err=%v", node, err)
	}

	d.SetAuditWriteHook(nil)
	if _, err := es.SoftDeleteIntentAudited(ctx, intentID, taskID, "out of scope", &audit); err != nil {
		t.Fatalf("soft delete commit failed: %v", err)
	}
	node, err = es.GetNode(intentID)
	if err != nil || node == nil || node.State != StateIntentDeleted {
		t.Fatalf("expected soft-deleted state, got node=%+v err=%v", node, err)
	}

	// 3. CancelIntentAudited (hard delete) rollback and commit with IntentCleanup counts.
	hardID := mustIntent(t, es, "hard cancel target")
	if err := es.SetIntentState(hardID, "paused"); err != nil {
		t.Fatal(err)
	}
	factID := mustNode(t, es, KindFact, "exclusive fact")
	mustLink(t, es, hardID, RelYields, factID)

	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	if _, err := es.CancelIntentAudited(ctx, hardID, taskID, "duplicate branch", &audit); !errors.Is(err, boom) {
		t.Fatalf("hard cancel with hook: err=%v, want boom", err)
	}
	if got, err := es.GetNode(hardID); err != nil || got == nil {
		t.Fatalf("expected hard-cancelled intent rolled back, got=%+v err=%v", got, err)
	}
	if got, err := es.GetNode(factID); err != nil || got == nil {
		t.Fatalf("expected exclusive fact rolled back, got=%+v err=%v", got, err)
	}

	d.SetAuditWriteHook(nil)
	cleanup, err := es.CancelIntentAudited(ctx, hardID, taskID, "duplicate branch", &audit)
	if err != nil {
		t.Fatalf("hard cancel commit failed: %v", err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	if got, err := es.GetNode(hardID); err != nil || got != nil {
		t.Fatalf("expected hard-cancelled intent removed, got=%+v err=%v", got, err)
	}
	hardEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intent",
		ResourceID:   strconv.FormatInt(hardID, 10),
		Action:       "intent.hard_cancelled",
	})
	if err != nil || len(hardEvents) != 1 {
		t.Fatalf("expected 1 hard_cancelled audit event, got len=%d err=%v", len(hardEvents), err)
	}
	var afterHard struct {
		Summary string        `json:"summary"`
		Mode    string        `json:"mode"`
		Reason  string        `json:"reason"`
		Cleanup IntentCleanup `json:"cleanup"`
	}
	if err := json.Unmarshal(hardEvents[0].AfterSnapshot, &afterHard); err != nil {
		t.Fatal(err)
	}
	if afterHard.Summary != "hard cancel target" || afterHard.Mode != "hard" || afterHard.Reason != "duplicate branch" || afterHard.Cleanup.Intents != 1 || afterHard.Cleanup.Facts != 1 {
		t.Fatalf("unexpected hard cancel after_snapshot: %+v", afterHard)
	}

	// 4. ReopenIntentAudited and ReopenBlockedIntentsAudited rollback and commit.
	blk1 := mustIntent(t, es, "blocked intent 1")
	if err := es.SetIntentBlockedReason(blk1, IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	blk2 := mustIntent(t, es, "blocked intent 2")
	if err := es.SetIntentState(blk2, "blocked"); err != nil {
		t.Fatal(err)
	}

	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	if reopened, err := es.ReopenIntentAudited(ctx, blk1, taskID, &audit); !errors.Is(err, boom) || reopened {
		t.Fatalf("reopen intent with hook: reopened=%v err=%v, want false/boom", reopened, err)
	}
	if got, err := es.GetNode(blk1); err != nil || got == nil || got.State != "blocked" {
		t.Fatalf("expected blk1 rolled back to blocked, got=%+v err=%v", got, err)
	}

	d.SetAuditWriteHook(nil)
	if reopened, err := es.ReopenIntentAudited(ctx, blk1, taskID, &audit); err != nil || !reopened {
		t.Fatalf("reopen intent commit failed: reopened=%v err=%v", reopened, err)
	}

	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	if n, err := es.ReopenBlockedIntentsAudited(ctx, taskID, &audit); !errors.Is(err, boom) || n != 0 {
		t.Fatalf("reopen blocked with hook: n=%d err=%v, want 0/boom", n, err)
	}
	if got, err := es.GetNode(blk2); err != nil || got == nil || got.State != "blocked" {
		t.Fatalf("expected blk2 rolled back to blocked, got=%+v err=%v", got, err)
	}

	d.SetAuditWriteHook(nil)
	if n, err := es.ReopenBlockedIntentsAudited(ctx, taskID, &audit); err != nil || n != 1 {
		t.Fatalf("reopen blocked commit failed: n=%d err=%v", n, err)
	}
	batchEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "task",
		ResourceID:   taskID,
		Action:       "intent.rerun_blocked",
	})
	if err != nil || len(batchEvents) != 1 {
		t.Fatalf("expected 1 rerun_blocked audit event, got len=%d err=%v", len(batchEvents), err)
	}
}

func TestResolveInterceptWithActorContextTransactionalAuditRollback(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()

	pendingID, err := d.CreateInterceptPending(0, 0, "task-tx", "worker", "Bash", []byte(`{"command":"id"}`), "manual approval", nil)
	if err != nil {
		t.Fatal(err)
	}
	actor := InterceptDecisionActor{
		ID:             "usr-reviewer-1",
		Email:          "reviewer.one@example.invalid",
		Role:           RoleReviewer,
		DecidedBy:      "reviewer.one@example.invalid",
		ResolutionType: ResolutionHumanApproved,
		Rationale:      "verified safe diagnostic check",
		Justification:  "verified safe diagnostic check",
	}

	boom := errors.New("injected governance_audit_logs failure")
	d.SetGovernanceAuditLogWriteHook(func(_ *sql.Tx, _ GovernanceAuditLogInput) error { return boom })
	t.Cleanup(func() { d.SetGovernanceAuditLogWriteHook(nil) })

	resolved, err := d.ResolveInterceptWithActorContext(ctx, pendingID, "allowed", "allow", actor.Rationale, actor)
	if !errors.Is(err, boom) || resolved {
		t.Fatalf("expected boom rollback, got resolved=%v err=%v", resolved, err)
	}
	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Status != "pending" {
		t.Fatalf("expected intercept_pending rolled back to pending, got detail=%+v err=%v", detail, err)
	}

	// Clearing hook commits both intercept_pending and governance_audit_logs atomically.
	d.SetGovernanceAuditLogWriteHook(nil)
	resolved, err = d.ResolveInterceptWithActorContext(ctx, pendingID, "allowed", "allow", actor.Rationale, actor)
	if err != nil || !resolved {
		t.Fatalf("expected commit after clearing hook, got resolved=%v err=%v", resolved, err)
	}
	detail, err = d.GetInterceptDetail(pendingID)
	if err != nil || detail == nil || detail.Status != "allowed" {
		t.Fatalf("expected intercept_pending status=allowed, got detail=%+v err=%v", detail, err)
	}
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM governance_audit_logs WHERE actor_id=$1 AND actor_role=$2 AND action='approval.allowed' AND resource_type='intercept_pending' AND resource_id=$3`,
		actor.ID, actor.Role, strconv.FormatInt(pendingID, 10)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 governance_audit_logs row for approval.allowed, got %d", count)
	}
}
