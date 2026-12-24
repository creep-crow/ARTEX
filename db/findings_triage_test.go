package db

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestFindingSLAPolicyAndAutoComputation(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)

	// 1. Default DefectDojo-aligned policy (7 / 30 / 90 / 120).
	policy, err := d.GetFindingSLAPolicy()
	if err != nil {
		t.Fatalf("GetFindingSLAPolicy: %v", err)
	}
	if policy.Critical != 7 || policy.High != 30 || policy.Medium != 90 || policy.Low != 120 {
		t.Fatalf("unexpected default SLA policy: %+v", policy)
	}

	// 2. New findings automatically receive SLA start & due timestamps.
	fCrit, err := d.AddFinding(0, 0, "sqli", "Critical SQLi", SeverityCritical, "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding critical: %v", err)
	}
	got, err := d.GetFinding(fCrit)
	if err != nil || got == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.SLAStartedAt == nil || got.SLADueAt == nil {
		t.Fatalf("expected automatic SLA timestamps, got start=%v due=%v", got.SLAStartedAt, got.SLADueAt)
	}
	diffDays := int(got.SLADueAt.Sub(*got.SLAStartedAt).Hours() / 24)
	if diffDays != 7 {
		t.Fatalf("critical SLA window = %d days, want 7", diffDays)
	}

	// 3. Updating workspace SLA policy persists and applies to new findings and severity changes.
	updatedPolicy, err := d.SetFindingSLAPolicyAudited(t.Context(), FindingSLAPolicy{
		Critical: 3,
		High:     14,
		Medium:   45,
		Low:      60,
	}, GovernanceAuditInput{Actor: "admin", ActorRole: RoleAdmin, Reason: "tighten SLA"})
	if err != nil {
		t.Fatalf("SetFindingSLAPolicyAudited: %v", err)
	}
	if updatedPolicy.High != 14 {
		t.Fatalf("updatedPolicy.High = %d, want 14", updatedPolicy.High)
	}

	// Invalid policy is rejected.
	if _, err := d.SetFindingSLAPolicyAudited(t.Context(), FindingSLAPolicy{Critical: 0, High: 14, Medium: 45, Low: 60}, GovernanceAuditInput{Actor: "admin", ActorRole: RoleAdmin}); !errors.Is(err, ErrInvalidSLAPolicy) {
		t.Fatalf("expected ErrInvalidSLAPolicy, got %v", err)
	}

	// Severity change recomputes SLA due date automatically when not manually overridden.
	sevHigh := SeverityHigh
	if _, err := d.PatchFindingTriage(t.Context(), fCrit, FindingTriagePatch{Severity: &sevHigh}, TriageActor{Name: "Alice", Role: RoleOperator}); err != nil {
		t.Fatalf("PatchFindingTriage severity: %v", err)
	}
	got, err = d.GetFinding(fCrit)
	if err != nil || got == nil {
		t.Fatalf("GetFinding after severity change: %v", err)
	}
	diffDays = int(got.SLADueAt.Sub(*got.SLAStartedAt).Hours() / 24)
	if diffDays != 14 {
		t.Fatalf("recomputed high SLA window = %d days, want 14", diffDays)
	}

	// Manual SLA override takes precedence over severity-based recomputation.
	overrideDue := time.Now().UTC().Add(5 * 24 * time.Hour).Truncate(time.Second)
	sevLow := SeverityLow
	if _, err := d.PatchFindingTriage(t.Context(), fCrit, FindingTriagePatch{
		Severity:    &sevLow,
		SetSLADueAt: true,
		SLADueAt:    &overrideDue,
	}, TriageActor{Name: "Alice", Role: RoleOperator}); err != nil {
		t.Fatalf("PatchFindingTriage manual SLA override: %v", err)
	}
	got, err = d.GetFinding(fCrit)
	if err != nil || got == nil || got.SLADueAt == nil {
		t.Fatalf("GetFinding after manual override: %v", err)
	}
	if !got.SLADueAt.UTC().Truncate(time.Second).Equal(overrideDue) {
		t.Fatalf("manual SLA due = %v, want %v", got.SLADueAt, overrideDue)
	}
}

func TestFindingDuplicateValidationAndSafeDeletion(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)

	f1, err := d.AddFinding(0, 0, "sqli", "Canonical #1", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(0, 0, "sqli", "Child #2", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	f3, err := d.AddFinding(0, 0, "sqli", "Grandchild #3", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	actor := TriageActor{Name: "Alice", Role: RoleOperator}

	// Self-reference rejected.
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &f1}, actor); !errors.Is(err, ErrDuplicateSelfReference) {
		t.Fatalf("self-reference error = %v, want ErrDuplicateSelfReference", err)
	}

	// Missing target rejected.
	missing := int64(99999999)
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &missing}, actor); !errors.Is(err, ErrDuplicateTargetMissing) {
		t.Fatalf("missing target error = %v, want ErrDuplicateTargetMissing", err)
	}

	// Link f2 -> f1 and f3 -> f2.
	dupStatus := FindingDuplicate
	if _, err := d.PatchFindingTriage(t.Context(), f2, FindingTriagePatch{Status: &dupStatus, SetDuplicateOf: true, DuplicateOf: &f1}, actor); err != nil {
		t.Fatalf("link f2->f1: %v", err)
	}
	if _, err := d.PatchFindingTriage(t.Context(), f3, FindingTriagePatch{Status: &dupStatus, SetDuplicateOf: true, DuplicateOf: &f2}, actor); err != nil {
		t.Fatalf("link f3->f2: %v", err)
	}

	// Cycle f1 -> f3 rejected.
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &f3}, actor); !errors.Is(err, ErrDuplicateCycle) {
		t.Fatalf("cycle f1->f3 error = %v, want ErrDuplicateCycle", err)
	}
	// Cycle f1 -> f2 rejected.
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &f2}, actor); !errors.Is(err, ErrDuplicateCycle) {
		t.Fatalf("cycle f1->f2 error = %v, want ErrDuplicateCycle", err)
	}

	// Deleting middle parent f2 re-points f3 -> f1 safely.
	if n, err := d.DeleteFinding(f2); err != nil || n != 1 {
		t.Fatalf("DeleteFinding(f2): n=%d err=%v", n, err)
	}
	got3, err := d.GetFinding(f3)
	if err != nil || got3 == nil {
		t.Fatalf("GetFinding(f3): %v", err)
	}
	if got3.DuplicateOf == nil || *got3.DuplicateOf != f1 {
		t.Fatalf("f3.DuplicateOf after deleting f2 = %v, want %d", got3.DuplicateOf, f1)
	}

	// Deleting root parent f1 clears f3.DuplicateOf safely.
	if n, err := d.DeleteFinding(f1); err != nil || n != 1 {
		t.Fatalf("DeleteFinding(f1): n=%d err=%v", n, err)
	}
	got3, err = d.GetFinding(f3)
	if err != nil || got3 == nil {
		t.Fatalf("GetFinding(f3) after deleting f1: %v", err)
	}
	if got3.DuplicateOf != nil {
		t.Fatalf("f3.DuplicateOf after deleting f1 = %v, want nil", *got3.DuplicateOf)
	}
}

func TestFindingTriageNotesAssigneesAndFilters(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)

	alice, err := d.CreateUser("", "alice", "alice@example.invalid", "Alice Chen", RoleOperator, "hash", true)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	inactive, err := d.CreateUser("", "disabled", "disabled@example.invalid", "Disabled User", RoleOperator, "hash", false)
	if err != nil {
		t.Fatalf("CreateUser inactive: %v", err)
	}

	assignees, err := d.ListActiveAssignees()
	if err != nil {
		t.Fatalf("ListActiveAssignees: %v", err)
	}
	if len(assignees) != 1 || assignees[0].ID != alice.ID {
		t.Fatalf("ListActiveAssignees = %+v, want only alice", assignees)
	}

	f1, err := d.AddFinding(0, 0, "sqli", "Overdue Finding", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(0, 0, "xss", "On Track Finding", SeverityLow, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}

	actor := TriageActor{ID: alice.ID, Name: alice.DisplayName, Role: alice.Role}

	// Assigning inactive user fails.
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{SetAssignee: true, AssigneeID: inactive.ID}, actor); !errors.Is(err, ErrAssigneeInvalid) {
		t.Fatalf("assign inactive user error = %v, want ErrAssigneeInvalid", err)
	}

	// Assign alice, set overdue SLA, change status to confirmed, and add rationale note in one transaction.
	pastDue := time.Now().UTC().Add(-48 * time.Hour)
	stConfirmed := FindingConfirmed
	if _, err := d.PatchFindingTriage(t.Context(), f1, FindingTriagePatch{
		Status:      &stConfirmed,
		SetAssignee: true,
		AssigneeID:  alice.ID,
		SetSLADueAt: true,
		SLADueAt:    &pastDue,
		Note:        "Confirmed exploitability in staging",
	}, actor); err != nil {
		t.Fatalf("PatchFindingTriage: %v", err)
	}

	// Check timeline contains events + comment.
	notes, err := d.ListFindingNotes(f1)
	if err != nil {
		t.Fatalf("ListFindingNotes: %v", err)
	}
	var eventCount, noteCount int
	var commentID, eventID int64
	for _, n := range notes {
		if n.EntryType == FindingNoteTypeEvent {
			eventCount++
			eventID = n.ID
		} else if n.EntryType == FindingNoteTypeComment {
			noteCount++
			commentID = n.ID
		}
	}
	if eventCount < 3 || noteCount != 1 {
		t.Fatalf("timeline counts events=%d notes=%d, want >=3 events and 1 note", eventCount, noteCount)
	}

	// Edit comment succeeds and sets edited_at; editing system event fails.
	edited, err := d.EditFindingNote(t.Context(), f1, commentID, "Updated rationale note", actor)
	if err != nil {
		t.Fatalf("EditFindingNote: %v", err)
	}
	if edited.Body != "Updated rationale note" || edited.EditedAt == nil || edited.EditedByName != alice.DisplayName {
		t.Fatalf("unexpected edited note: %+v", edited)
	}
	if _, err := d.EditFindingNote(t.Context(), f1, eventID, "tamper", actor); !errors.Is(err, ErrNoteNotEditable) {
		t.Fatalf("editing system event error = %v, want ErrNoteNotEditable", err)
	}

	// Filter by assignee and SLA state.
	byAlice, totalAlice, err := d.ListFindingsPage(FindingFilter{AssigneeID: alice.ID}, 1, 20)
	if err != nil || totalAlice != 1 || len(byAlice) != 1 || byAlice[0].ID != f1 {
		t.Fatalf("filter by assignee: total=%d len=%d err=%v", totalAlice, len(byAlice), err)
	}
	unassigned, totalUnassigned, err := d.ListFindingsPage(FindingFilter{AssigneeID: FindingUnassignedAssignee}, 1, 20)
	if err != nil || totalUnassigned != 1 || len(unassigned) != 1 || unassigned[0].ID != f2 {
		t.Fatalf("filter unassigned: total=%d len=%d err=%v", totalUnassigned, len(unassigned), err)
	}
	overdue, totalOverdue, err := d.ListFindingsPage(FindingFilter{SLAState: FindingSLAOverdue}, 1, 20)
	if err != nil || totalOverdue != 1 || len(overdue) != 1 || overdue[0].ID != f1 {
		t.Fatalf("filter overdue: total=%d len=%d err=%v", totalOverdue, len(overdue), err)
	}
	stats, err := d.FindingStats()
	if err != nil {
		t.Fatalf("FindingStats: %v", err)
	}
	if stats.Overdue != 1 {
		t.Fatalf("stats.Overdue = %d, want 1", stats.Overdue)
	}
}

func TestFindingSLAClearSurvivesReinitAndCustomPolicy(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)
	ctx := t.Context()
	actor := TriageActor{Name: "Alice", Role: RoleOperator}
	noSleep := func(time.Duration) {}

	// 0. Exact regression: add a high-severity open finding under default policy (30d),
	// clear sla_due_at with FindingTriagePatch{SetSLADueAt: true}, assert GetFinding returns
	// nil SLADueAt, then run applySchemaWithRetry and confirm SLADueAt stays nil.
	fHighDefault, err := d.AddFinding(0, 0, "sqli", "Cleared High Default Policy", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding high default: %v", err)
	}
	if _, err := d.PatchFindingTriage(ctx, fHighDefault, FindingTriagePatch{SetSLADueAt: true}, actor); err != nil {
		t.Fatalf("PatchFindingTriage clear high default SLA: %v", err)
	}
	highClearedBefore, err := d.GetFinding(fHighDefault)
	if err != nil || highClearedBefore == nil {
		t.Fatalf("GetFinding highClearedBefore: f=%+v err=%v", highClearedBefore, err)
	}
	if highClearedBefore.SLADueAt != nil {
		t.Fatalf("expected nil SLADueAt immediately after clear, got %v", *highClearedBefore.SLADueAt)
	}
	if err := applySchemaWithRetry(ctx, d.DB, noSleep); err != nil {
		t.Fatalf("applySchemaWithRetry after default-policy clear: %v", err)
	}
	highClearedAfter, err := d.GetFinding(fHighDefault)
	if err != nil || highClearedAfter == nil {
		t.Fatalf("GetFinding highClearedAfter: f=%+v err=%v", highClearedAfter, err)
	}
	if highClearedAfter.SLADueAt != nil {
		t.Fatalf("cleared high-severity SLADueAt returned after applySchemaWithRetry: got %v, want nil", *highClearedAfter.SLADueAt)
	}

	// 1. Configure a custom SLA policy distinct from defaults (7/30/90/120).
	if _, err := d.SetFindingSLAPolicyAudited(ctx, FindingSLAPolicy{
		Critical: 3,
		High:     14,
		Medium:   45,
		Low:      60,
	}, GovernanceAuditInput{Actor: "admin", ActorRole: RoleAdmin, Reason: "custom SLA policy"}); err != nil {
		t.Fatalf("SetFindingSLAPolicyAudited: %v", err)
	}

	// 2. Create two open findings under the custom policy.
	fCleared, err := d.AddFinding(0, 0, "sqli", "Cleared Open Finding", SeverityCritical, "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding critical: %v", err)
	}
	fKept, err := d.AddFinding(0, 0, "xss", "Kept Open Finding", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding high: %v", err)
	}
	keptBefore, err := d.GetFinding(fKept)
	if err != nil || keptBefore == nil || keptBefore.SLADueAt == nil || keptBefore.SLAStartedAt == nil {
		t.Fatalf("GetFinding keptBefore: f=%+v err=%v", keptBefore, err)
	}
	if gotDays := int(keptBefore.SLADueAt.Sub(*keptBefore.SLAStartedAt).Hours() / 24); gotDays != 14 {
		t.Fatalf("custom high SLA window = %d days, want 14", gotDays)
	}

	// 3. Explicitly clear sla_due_at on the open critical finding.
	if _, err := d.PatchFindingTriage(ctx, fCleared, FindingTriagePatch{
		SetSLADueAt: true,
		SLADueAt:    nil,
	}, actor); err != nil {
		t.Fatalf("PatchFindingTriage clear SLA: %v", err)
	}
	clearedBefore, err := d.GetFinding(fCleared)
	if err != nil || clearedBefore == nil {
		t.Fatalf("GetFinding clearedBefore: %v", err)
	}
	if clearedBefore.SLADueAt != nil {
		t.Fatalf("expected nil SLADueAt immediately after clear, got %v", *clearedBefore.SLADueAt)
	}

	// 4. Re-run applySchemaWithRetry twice (simulating server restarts).
	for i := 1; i <= 2; i++ {
		if err := applySchemaWithRetry(ctx, d.DB, noSleep); err != nil {
			t.Fatalf("re-run applySchemaWithRetry #%d: %v", i, err)
		}
	}

	clearedAfter, err := d.GetFinding(fCleared)
	if err != nil || clearedAfter == nil {
		t.Fatalf("GetFinding clearedAfter: %v", err)
	}
	if clearedAfter.SLADueAt != nil {
		t.Fatalf("cleared SLADueAt did not survive restart: got %v, want nil", *clearedAfter.SLADueAt)
	}
	if st := ComputeFindingSLAState(clearedAfter.Status, clearedAfter.SLADueAt, time.Now().UTC()); st != FindingSLANone {
		t.Fatalf("SLA state after clear + restart = %q, want %q", st, FindingSLANone)
	}
	keptAfter, err := d.GetFinding(fKept)
	if err != nil || keptAfter == nil || keptAfter.SLADueAt == nil {
		t.Fatalf("GetFinding keptAfter: f=%+v err=%v", keptAfter, err)
	}
	if !keptAfter.SLADueAt.Equal(*keptBefore.SLADueAt) {
		t.Fatalf("kept SLADueAt mutated across restart: got %v, want %v", *keptAfter.SLADueAt, *keptBefore.SLADueAt)
	}

	// 5. Simulate a legacy database upgrade where sla_due_at does not exist yet
	// while a custom SLA policy is already stored in settings.
	fClosed, err := d.AddFinding(0, 0, "info", "Closed Legacy Finding", SeverityCritical, "s", "e", "w", nil)
	if err != nil {
		t.Fatalf("AddFinding closed: %v", err)
	}
	if _, err := d.SetFindingStatus(fClosed, FindingFixed); err != nil {
		t.Fatalf("SetFindingStatus closed: %v", err)
	}
	if _, err := d.ExecContext(ctx, `ALTER TABLE findings DROP COLUMN sla_due_at`); err != nil {
		t.Fatalf("drop sla_due_at to simulate legacy schema: %v", err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET sla_started_at = NULL`); err != nil {
		t.Fatalf("clear sla_started_at to simulate legacy schema: %v", err)
	}
	if err := applySchemaWithRetry(ctx, d.DB, noSleep); err != nil {
		t.Fatalf("run legacy upgrade applySchemaWithRetry: %v", err)
	}

	// Legacy open rows must be backfilled using the custom policy (3d critical, 14d high),
	// while legacy closed rows remain NULL.
	upgradedCrit, err := d.GetFinding(fCleared)
	if err != nil || upgradedCrit == nil || upgradedCrit.SLADueAt == nil || upgradedCrit.SLAStartedAt == nil {
		t.Fatalf("GetFinding upgradedCrit: f=%+v err=%v", upgradedCrit, err)
	}
	if gotDays := int(upgradedCrit.SLADueAt.Sub(*upgradedCrit.SLAStartedAt).Hours() / 24); gotDays != 3 {
		t.Fatalf("legacy backfill critical window = %d days, want custom policy 3", gotDays)
	}
	upgradedHigh, err := d.GetFinding(fKept)
	if err != nil || upgradedHigh == nil || upgradedHigh.SLADueAt == nil || upgradedHigh.SLAStartedAt == nil {
		t.Fatalf("GetFinding upgradedHigh: f=%+v err=%v", upgradedHigh, err)
	}
	if gotDays := int(upgradedHigh.SLADueAt.Sub(*upgradedHigh.SLAStartedAt).Hours() / 24); gotDays != 14 {
		t.Fatalf("legacy backfill high window = %d days, want custom policy 14", gotDays)
	}
	upgradedClosed, err := d.GetFinding(fClosed)
	if err != nil || upgradedClosed == nil {
		t.Fatalf("GetFinding upgradedClosed: %v", err)
	}
	if upgradedClosed.SLADueAt != nil {
		t.Fatalf("legacy closed finding should remain nil SLADueAt, got %v", *upgradedClosed.SLADueAt)
	}

	// Clearing again after the one-time backfill must survive subsequent restarts.
	if _, err := d.PatchFindingTriage(ctx, fCleared, FindingTriagePatch{
		SetSLADueAt: true,
		SLADueAt:    nil,
	}, actor); err != nil {
		t.Fatalf("PatchFindingTriage clear after upgrade: %v", err)
	}
	if err := applySchemaWithRetry(ctx, d.DB, noSleep); err != nil {
		t.Fatalf("re-run applySchemaWithRetry after upgrade clear: %v", err)
	}
	finalCleared, err := d.GetFinding(fCleared)
	if err != nil || finalCleared == nil {
		t.Fatalf("GetFinding finalCleared: %v", err)
	}
	if finalCleared.SLADueAt != nil {
		t.Fatalf("cleared SLADueAt after upgrade did not survive restart: got %v, want nil", *finalCleared.SLADueAt)
	}
}

func TestFindingDuplicateGraphLockDoesNotReuseReservedKeys(t *testing.T) {
	reserved := map[string]int64{
		"schema migration":         schemaMigrationLockKey,
		"cross-package test suite": 7337741002,
		"company scope":            companyScopeMutationLock,
		"finding evidence":         findingEvidenceLockKey,
	}
	for name, key := range reserved {
		if findingDuplicateGraphLockKey == key {
			t.Fatalf("findingDuplicateGraphLockKey reuses the %s advisory lock key %d", name, key)
		}
	}
}

func assertNoDuplicateCycle(t *testing.T, d *DB, ids []int64) {
	t.Helper()
	for _, start := range ids {
		visited := map[int64]bool{}
		cur := start
		for {
			if visited[cur] {
				t.Fatalf("duplicate_of cycle detected starting from finding %d (revisited %d)", start, cur)
			}
			visited[cur] = true
			f, err := d.GetFinding(cur)
			if err != nil {
				t.Fatalf("GetFinding(%d): %v", cur, err)
			}
			if f == nil || f.DuplicateOf == nil {
				break
			}
			cur = *f.DuplicateOf
		}
	}
}

func TestFindingDuplicateConcurrentCyclePrevention(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)
	ctx := t.Context()
	actor := TriageActor{Name: "Alice", Role: RoleOperator}

	a, err := d.AddFinding(0, 0, "sqli", "Finding A", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.AddFinding(0, 0, "sqli", "Finding B", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.AddFinding(0, 0, "sqli", "Finding C", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	fD, err := d.AddFinding(0, 0, "sqli", "Finding D", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-link B -> C and D -> A.
	if _, err := d.PatchFindingTriage(ctx, b, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &c}, actor); err != nil {
		t.Fatalf("link B->C: %v", err)
	}
	if _, err := d.PatchFindingTriage(ctx, fD, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &a}, actor); err != nil {
		t.Fatalf("link D->A: %v", err)
	}

	// Part 1: Deterministic 2-transaction test directly on BeginTx + validateDuplicateTargetTx
	// (bypassing WithEvidenceTx) to prove validateDuplicateTargetTx itself serializes graph writes.
	tx1, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx tx1: %v", err)
	}
	defer tx1.Rollback()
	if _, err := validateDuplicateTargetTx(ctx, tx1, a, b); err != nil {
		t.Fatalf("tx1 validateDuplicateTargetTx(A->B): %v", err)
	}
	if _, err := tx1.ExecContext(ctx, `UPDATE findings SET duplicate_of = $2 WHERE id = $1`, a, b); err != nil {
		t.Fatalf("tx1 update A->B: %v", err)
	}

	tx2Started := make(chan struct{})
	tx2Result := make(chan error, 1)
	go func() {
		tx2, err := d.BeginTx(ctx, nil)
		if err != nil {
			tx2Result <- err
			return
		}
		defer tx2.Rollback()
		close(tx2Started)
		if _, err := validateDuplicateTargetTx(ctx, tx2, c, fD); err != nil {
			tx2Result <- err
			return
		}
		if _, err := tx2.ExecContext(ctx, `UPDATE findings SET duplicate_of = $2 WHERE id = $1`, c, fD); err != nil {
			tx2Result <- err
			return
		}
		tx2Result <- tx2.Commit()
	}()

	<-tx2Started
	// Give tx2 a moment to enter validateDuplicateTargetTx and block on the advisory lock;
	// if it were NOT blocked, it would validate against the uncommitted snapshot and commit a cycle.
	select {
	case earlyErr := <-tx2Result:
		t.Fatalf("tx2 completed before tx1 committed (not serialized): err=%v", earlyErr)
	case <-time.After(75 * time.Millisecond):
	}

	if err := tx1.Commit(); err != nil {
		t.Fatalf("tx1 commit: %v", err)
	}

	select {
	case err := <-tx2Result:
		if !errors.Is(err, ErrDuplicateCycle) {
			t.Fatalf("tx2 error = %v, want ErrDuplicateCycle", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for tx2 to unblock after tx1 commit")
	}
	assertNoDuplicateCycle(t, d, []int64{a, b, c, fD})

	// Part 2: Concurrent PatchFindingTriage stress rounds linking A->B and C->D simultaneously.
	for round := 0; round < 10; round++ {
		if _, err := d.PatchFindingTriage(ctx, a, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: nil}, actor); err != nil {
			t.Fatalf("round %d reset A: %v", round, err)
		}
		if _, err := d.PatchFindingTriage(ctx, c, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: nil}, actor); err != nil {
			t.Fatalf("round %d reset C: %v", round, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var errAB, errCD error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, errAB = d.PatchFindingTriage(ctx, a, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &b}, actor)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, errCD = d.PatchFindingTriage(ctx, c, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &fD}, actor)
		}()
		close(start)
		wg.Wait()

		okAB := errAB == nil
		okCD := errCD == nil
		if okAB == okCD {
			t.Fatalf("round %d: expected exactly one link to succeed and one to fail with ErrDuplicateCycle; errAB=%v errCD=%v", round, errAB, errCD)
		}
		if !okAB && !errors.Is(errAB, ErrDuplicateCycle) {
			t.Fatalf("round %d: unexpected errAB=%v, want ErrDuplicateCycle", round, errAB)
		}
		if !okCD && !errors.Is(errCD, ErrDuplicateCycle) {
			t.Fatalf("round %d: unexpected errCD=%v, want ErrDuplicateCycle", round, errCD)
		}
		assertNoDuplicateCycle(t, d, []int64{a, b, c, fD})
	}

	// Part 3: Concurrent linking vs deletion serialization (link E->F while deleting F where F->A).
	fParent, err := d.AddFinding(0, 0, "sqli", "Mid Parent", SeverityMedium, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	fChild, err := d.AddFinding(0, 0, "sqli", "Concurrent Child", SeverityMedium, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PatchFindingTriage(ctx, fParent, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &a}, actor); err != nil {
		t.Fatalf("link fParent->a: %v", err)
	}

	delCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := make(chan struct{})
	var wg sync.WaitGroup
	var linkErr, delErr error
	var deletedN int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, linkErr = d.PatchFindingTriage(delCtx, fChild, FindingTriagePatch{SetDuplicateOf: true, DuplicateOf: &fParent}, actor)
	}()
	go func() {
		defer wg.Done()
		<-start
		deletedN, delErr = d.DeleteFinding(fParent)
	}()
	close(start)
	wg.Wait()

	if delErr != nil || deletedN != 1 {
		t.Fatalf("concurrent DeleteFinding(fParent): n=%d err=%v", deletedN, delErr)
	}
	gotChild, err := d.GetFinding(fChild)
	if err != nil || gotChild == nil {
		t.Fatalf("GetFinding(fChild): %v", err)
	}
	switch {
	case linkErr == nil:
		// Link committed before delete -> delete must have repointed fChild to fParent's parent (a).
		if gotChild.DuplicateOf == nil || *gotChild.DuplicateOf != a {
			t.Fatalf("fChild.DuplicateOf after link-then-delete = %v, want %d", gotChild.DuplicateOf, a)
		}
	case errors.Is(linkErr, ErrDuplicateTargetMissing):
		// Delete committed before link -> fChild remains unlinked.
		if gotChild.DuplicateOf != nil {
			t.Fatalf("fChild.DuplicateOf after delete-then-link = %v, want nil", *gotChild.DuplicateOf)
		}
	default:
		t.Fatalf("unexpected concurrent link error: %v", linkErr)
	}
	assertNoDuplicateCycle(t, d, []int64{a, b, c, fD, fChild})
}

func TestBatchPatchFindingTriageOptionalStatusAndMetadata(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)

	alice, err := d.CreateUser("", "batch-alice", "batch-alice@example.invalid", "Alice", RoleOperator, "hash", true)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	canonical, err := d.AddFinding(0, 0, "sqli", "Canonical", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	f1, err := d.AddFinding(0, 0, "sqli", "Target #1", SeverityHigh, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(0, 0, "xss", "Target #2", SeverityMedium, "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	actor := TriageActor{ID: alice.ID, Name: alice.DisplayName, Role: alice.Role}

	// Empty status without assignee_id or sla_due_at is rejected.
	if _, err := d.BatchPatchFindingTriage(t.Context(), []int64{f1}, BatchFindingTriageInput{}, actor); err == nil {
		t.Fatalf("expected error when status, assignee, and SLA are all omitted")
	}

	// Metadata-only batch assign + SLA update without changing status.
	due := time.Date(2026, 6, 30, 23, 59, 59, 0, time.UTC)
	res, err := d.BatchPatchFindingTriage(t.Context(), []int64{f1, f2}, BatchFindingTriageInput{
		SetAssignee: true,
		AssigneeID:  alice.ID,
		SetSLADueAt: true,
		SLADueAt:    &due,
	}, actor)
	if err != nil {
		t.Fatalf("metadata-only BatchPatchFindingTriage: %v", err)
	}
	if len(res.UpdatedIDs) != 2 || len(res.UnchangedIDs) != 0 || len(res.NotifyFailedIDs) != 0 {
		t.Fatalf("unexpected metadata-only result: %+v", res)
	}
	for _, id := range []int64{f1, f2} {
		got, err := d.GetFinding(id)
		if err != nil || got == nil {
			t.Fatalf("GetFinding(%d): %v", id, err)
		}
		if got.Status != FindingPending {
			t.Fatalf("finding %d status = %q, want %q", id, got.Status, FindingPending)
		}
		if got.AssigneeID != alice.ID {
			t.Fatalf("finding %d assignee = %q, want %q", id, got.AssigneeID, alice.ID)
		}
		if got.SLADueAt == nil || !got.SLADueAt.UTC().Equal(due) {
			t.Fatalf("finding %d sla_due_at = %v, want %v", id, got.SLADueAt, due)
		}
	}

	// Repeating the exact same metadata-only update reports all rows as unchanged.
	repeatRes, err := d.BatchPatchFindingTriage(t.Context(), []int64{f1, f2}, BatchFindingTriageInput{
		SetAssignee: true,
		AssigneeID:  alice.ID,
		SetSLADueAt: true,
		SLADueAt:    &due,
	}, actor)
	if err != nil {
		t.Fatalf("idempotent metadata-only BatchPatchFindingTriage: %v", err)
	}
	if len(repeatRes.UpdatedIDs) != 0 || len(repeatRes.UnchangedIDs) != 2 {
		t.Fatalf("expected 0 updated and 2 unchanged on repeat, got %+v", repeatRes)
	}

	// Unassigning owner without changing status counts as updated.
	unassignRes, err := d.BatchPatchFindingTriage(t.Context(), []int64{f1}, BatchFindingTriageInput{
		SetAssignee: true,
		AssigneeID:  "",
	}, actor)
	if err != nil {
		t.Fatalf("unassign BatchPatchFindingTriage: %v", err)
	}
	if len(unassignRes.UpdatedIDs) != 1 || unassignRes.UpdatedIDs[0] != f1 {
		t.Fatalf("expected f1 updated on unassign, got %+v", unassignRes)
	}
	got1, err := d.GetFinding(f1)
	if err != nil || got1 == nil || got1.AssigneeID != "" {
		t.Fatalf("finding f1 should be unassigned, got %+v err=%v", got1, err)
	}

	// Bulk duplicate transition with rationale note and canonical duplicate_of.
	dupRes, err := d.BatchPatchFindingTriage(t.Context(), []int64{f1, f2}, BatchFindingTriageInput{
		Status:         FindingDuplicate,
		Note:           "Same root cause as canonical finding",
		SetDuplicateOf: true,
		DuplicateOf:    &canonical,
	}, actor)
	if err != nil {
		t.Fatalf("bulk duplicate BatchPatchFindingTriage: %v", err)
	}
	if len(dupRes.UpdatedIDs) != 2 {
		t.Fatalf("expected 2 updated on bulk duplicate, got %+v", dupRes)
	}
	for _, id := range []int64{f1, f2} {
		got, err := d.GetFinding(id)
		if err != nil || got == nil {
			t.Fatalf("GetFinding(%d): %v", id, err)
		}
		if got.Status != FindingDuplicate || got.DuplicateOf == nil || *got.DuplicateOf != canonical {
			t.Fatalf("finding %d = status:%s dup:%v, want duplicate -> %d", id, got.Status, got.DuplicateOf, canonical)
		}
		notes, err := d.ListFindingNotes(id)
		if err != nil {
			t.Fatalf("ListFindingNotes(%d): %v", id, err)
		}
		foundNote := false
		for _, n := range notes {
			if n.EntryType == FindingNoteTypeComment && n.Body == "Same root cause as canonical finding" {
				foundNote = true
				break
			}
		}
		if !foundNote {
			t.Fatalf("expected rationale note recorded for finding %d", id)
		}
	}
}
