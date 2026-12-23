package db

import (
	"errors"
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
