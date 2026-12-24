package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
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

func TestExplorationIntentAuditRedactsFreeTextAndPreservesMetadata(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()

	expID, err := d.CreateExploration("audit redaction", "verify write-time redaction for intent audit events")
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(expID)
	taskID := "task-redact-42"

	const (
		syntheticSummary       = "probe endpoint api_key=REVIEW_SYNTHETIC_01"
		syntheticReason        = "operator override Bearer REVIEW_SYNTHETIC_02"
		syntheticBlockedReason = "upstream failed password=REVIEW_SYNTHETIC_03"
		actorName              = "op.alice@example.invalid"
	)
	secrets := []string{"REVIEW_SYNTHETIC_01", "REVIEW_SYNTHETIC_02", "REVIEW_SYNTHETIC_03"}

	audit := GovernanceAuditInput{
		Actor:     actorName,
		ActorRole: RoleOperator,
		Reason:    syntheticReason,
	}

	assertEventRedacted := func(t *testing.T, ev GovernanceAuditEvent) {
		t.Helper()
		if ev.Actor != actorName || ev.ActorRole != RoleOperator {
			t.Fatalf("event %s: actor/role altered: actor=%q role=%q", ev.Action, ev.Actor, ev.ActorRole)
		}
		for _, sec := range secrets {
			if strings.Contains(ev.Reason, sec) {
				t.Errorf("event %s leaked %q in reason: %q", ev.Action, sec, ev.Reason)
			}
			if strings.Contains(string(ev.BeforeSnapshot), sec) {
				t.Errorf("event %s leaked %q in before_snapshot: %s", ev.Action, sec, string(ev.BeforeSnapshot))
			}
			if strings.Contains(string(ev.AfterSnapshot), sec) {
				t.Errorf("event %s leaked %q in after_snapshot: %s", ev.Action, sec, string(ev.AfterSnapshot))
			}
		}
		if !strings.Contains(ev.Reason, RedactedValue) {
			t.Errorf("event %s expected %q in reason, got %q", ev.Action, RedactedValue, ev.Reason)
		}
		if !json.Valid(ev.BeforeSnapshot) || !json.Valid(ev.AfterSnapshot) {
			t.Errorf("event %s produced invalid JSON snapshots: before=%s after=%s", ev.Action, string(ev.BeforeSnapshot), string(ev.AfterSnapshot))
		}
	}

	// 1. CompareAndSetIntentStateAudited (pause/resume) + SoftDeleteIntentAudited.
	softID := mustIntent(t, es, syntheticSummary)
	if err := es.SetIntentState(softID, "running"); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.CompareAndSetIntentStateAudited(ctx, softID, "running", "paused", taskID, "intent.paused", &audit); err != nil || !ok {
		t.Fatalf("pause intent: ok=%v err=%v", ok, err)
	}
	if ok, err := es.CompareAndSetIntentStateAudited(ctx, softID, "paused", "open", taskID, "intent.resumed", &audit); err != nil || !ok {
		t.Fatalf("resume intent: ok=%v err=%v", ok, err)
	}

	// Soft-delete with empty audit.Reason so fallback to delete reason is also covered.
	softAudit := GovernanceAuditInput{Actor: actorName, ActorRole: RoleOperator}
	gotSummary, err := es.SoftDeleteIntentAudited(ctx, softID, taskID, syntheticReason, &softAudit)
	if err != nil {
		t.Fatalf("SoftDeleteIntentAudited: %v", err)
	}
	if gotSummary != syntheticSummary {
		t.Fatalf("SoftDeleteIntentAudited returned altered summary %q, want %q", gotSummary, syntheticSummary)
	}
	softNode, err := es.GetNode(softID)
	if err != nil || softNode == nil {
		t.Fatalf("GetNode(softID): node=%+v err=%v", softNode, err)
	}
	if got := intentSummaryFromPayload(softNode.Payload); got != syntheticSummary {
		t.Fatalf("original intent payload summary altered: got %q want %q", got, syntheticSummary)
	}
	if softNode.DeleteReason != syntheticReason {
		t.Fatalf("original intent delete_reason altered: got %q want %q", softNode.DeleteReason, syntheticReason)
	}

	softEvents, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intent",
		ResourceID:   strconv.FormatInt(softID, 10),
	})
	if err != nil || total != 3 || len(softEvents) != 3 {
		t.Fatalf("expected 3 audit events for softID, got total=%d len=%d err=%v", total, len(softEvents), err)
	}
	for _, ev := range softEvents {
		assertEventRedacted(t, ev)
		if !strings.Contains(string(ev.BeforeSnapshot), RedactedValue) || !strings.Contains(string(ev.AfterSnapshot), RedactedValue) {
			t.Errorf("event %s missing %q in snapshots: before=%s after=%s", ev.Action, RedactedValue, string(ev.BeforeSnapshot), string(ev.AfterSnapshot))
		}
	}

	// 2. CancelIntentAudited (hard delete): redact free text, preserve cleanup counters & actor.
	hardID := mustIntent(t, es, syntheticSummary)
	factID := mustNode(t, es, KindFact, "exclusive fact")
	mustLink(t, es, hardID, RelYields, factID)

	cleanup, err := es.CancelIntentAudited(ctx, hardID, taskID, syntheticReason, &audit)
	if err != nil {
		t.Fatalf("CancelIntentAudited: %v", err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	hardEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intent",
		ResourceID:   strconv.FormatInt(hardID, 10),
		Action:       "intent.hard_cancelled",
	})
	if err != nil || len(hardEvents) != 1 {
		t.Fatalf("expected 1 hard_cancelled event, got len=%d err=%v", len(hardEvents), err)
	}
	assertEventRedacted(t, hardEvents[0])
	var afterHard struct {
		Summary string        `json:"summary"`
		Mode    string        `json:"mode"`
		Reason  string        `json:"reason"`
		Cleanup IntentCleanup `json:"cleanup"`
	}
	if err := json.Unmarshal(hardEvents[0].AfterSnapshot, &afterHard); err != nil {
		t.Fatalf("unmarshal hard after_snapshot: %v", err)
	}
	if afterHard.Mode != "hard" || afterHard.Cleanup.Intents != 1 || afterHard.Cleanup.Facts != 1 {
		t.Fatalf("hard_cancelled lost mode/cleanup counters: %+v", afterHard)
	}
	if !strings.Contains(afterHard.Summary, RedactedValue) || !strings.Contains(afterHard.Reason, RedactedValue) {
		t.Fatalf("hard_cancelled expected redacted summary/reason: %+v", afterHard)
	}

	// 3. ReopenIntentAudited (single rerun): redact summary, blocked_reason, and reason; preserve original intent payload.
	rerunID := mustIntent(t, es, syntheticSummary)
	if err := es.SetIntentBlockedReason(rerunID, syntheticBlockedReason); err != nil {
		t.Fatal(err)
	}
	if reopened, err := es.ReopenIntentAudited(ctx, rerunID, taskID, &audit); err != nil || !reopened {
		t.Fatalf("ReopenIntentAudited: reopened=%v err=%v", reopened, err)
	}
	rerunNode, err := es.GetNode(rerunID)
	if err != nil || rerunNode == nil || intentSummaryFromPayload(rerunNode.Payload) != syntheticSummary {
		t.Fatalf("original rerun intent payload altered: node=%+v err=%v", rerunNode, err)
	}
	rerunEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intent",
		ResourceID:   strconv.FormatInt(rerunID, 10),
		Action:       "intent.rerun",
	})
	if err != nil || len(rerunEvents) != 1 {
		t.Fatalf("expected 1 intent.rerun event, got len=%d err=%v", len(rerunEvents), err)
	}
	assertEventRedacted(t, rerunEvents[0])
	if !strings.Contains(string(rerunEvents[0].BeforeSnapshot), RedactedValue) || !strings.Contains(string(rerunEvents[0].AfterSnapshot), RedactedValue) {
		t.Fatalf("intent.rerun missing %q in snapshots: before=%s after=%s", RedactedValue, string(rerunEvents[0].BeforeSnapshot), string(rerunEvents[0].AfterSnapshot))
	}

	// 4. ReopenBlockedIntentsAudited (batch rerun): redact summary/blocked_reason/reason, preserve counts & original payload.
	blk1 := mustIntent(t, es, syntheticSummary)
	blk2 := mustIntent(t, es, syntheticSummary)
	if err := es.SetIntentBlockedReason(blk1, syntheticBlockedReason); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentBlockedReason(blk2, syntheticBlockedReason); err != nil {
		t.Fatal(err)
	}
	reopenedCount, err := es.ReopenBlockedIntentsAudited(ctx, taskID, &audit)
	if err != nil || reopenedCount != 2 {
		t.Fatalf("ReopenBlockedIntentsAudited: count=%d err=%v", reopenedCount, err)
	}
	for _, id := range []int64{blk1, blk2} {
		n, err := es.GetNode(id)
		if err != nil || n == nil || intentSummaryFromPayload(n.Payload) != syntheticSummary {
			t.Fatalf("original blocked intent %d payload altered: node=%+v err=%v", id, n, err)
		}
	}
	batchEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "task",
		ResourceID:   taskID,
		Action:       "intent.rerun_blocked",
	})
	if err != nil || len(batchEvents) != 1 {
		t.Fatalf("expected 1 intent.rerun_blocked event, got len=%d err=%v", len(batchEvents), err)
	}
	assertEventRedacted(t, batchEvents[0])
	var beforeBatch struct {
		BlockedCount int `json:"blocked_count"`
		Intents      []struct {
			IntentID      int64  `json:"intent_id"`
			BlockedReason string `json:"blocked_reason"`
			Summary       string `json:"summary"`
		} `json:"intents"`
	}
	if err := json.Unmarshal(batchEvents[0].BeforeSnapshot, &beforeBatch); err != nil {
		t.Fatalf("unmarshal batch before_snapshot: %v", err)
	}
	if beforeBatch.BlockedCount != 2 || len(beforeBatch.Intents) != 2 {
		t.Fatalf("batch before_snapshot lost counts: %+v", beforeBatch)
	}
	for _, item := range beforeBatch.Intents {
		if !strings.Contains(item.Summary, RedactedValue) || !strings.Contains(item.BlockedReason, RedactedValue) {
			t.Errorf("batch item missing %q: %+v", RedactedValue, item)
		}
	}
	var afterBatch struct {
		ReopenedCount int64   `json:"reopened_count"`
		IntentIDs     []int64 `json:"intent_ids"`
	}
	if err := json.Unmarshal(batchEvents[0].AfterSnapshot, &afterBatch); err != nil {
		t.Fatalf("unmarshal batch after_snapshot: %v", err)
	}
	if afterBatch.ReopenedCount != 2 || len(afterBatch.IntentIDs) != 2 {
		t.Fatalf("batch after_snapshot lost counts/ids: %+v", afterBatch)
	}
}
