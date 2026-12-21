package db

import (
	"fmt"
	"sync"
	"testing"
)

func TestGuardAuditPersistencePaginationAndCascade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// Verify schema migration is idempotent on already-migrated databases.
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("re-open existing database: %v", err)
	}
	d2.Close()

	task, err := d.CreateTask("guard-audit-pg-test", "verify guard audit persistence", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	// Insert 2,500 audit rows to verify persistence past the old 2,000-entry RAM cap.
	const total = 2500
	baseTS := int64(1700000000)
	var firstID, lastID int64
	for i := range total {
		action := "allow"
		reason := ""
		if i%50 == 0 {
			action = "block"
			reason = "policy"
		}
		id, err := d.InsertGuardAudit(task.ID, baseTS+int64(i), "Bash", action, reason, fmt.Sprintf("echo %d", i))
		if err != nil {
			t.Fatalf("InsertGuardAudit(%d): %v", i, err)
		}
		if i == 0 {
			firstID = id
		}
		lastID = id
	}

	// Page backward through all 2,500 entries using limit=500 and before_id.
	var collected []GuardAuditEntry
	var beforeID int64
	pages := 0
	for {
		entries, hasMore, err := d.ListGuardAudit(task.ID, 500, beforeID)
		if err != nil {
			t.Fatalf("ListGuardAudit(before=%d): %v", beforeID, err)
		}
		if len(entries) == 0 {
			t.Fatalf("unexpected empty page at iteration %d", pages)
		}
		// Entries within each page must be in ascending chronological order.
		for i := 1; i < len(entries); i++ {
			if entries[i].ID <= entries[i-1].ID {
				t.Fatalf("page %d not ascending: id[%d]=%d <= id[%d]=%d", pages, i, entries[i].ID, i-1, entries[i-1].ID)
			}
		}
		// Prepend older page to reconstruct full chronological slice.
		collected = append(entries, collected...)
		pages++
		if !hasMore {
			break
		}
		beforeID = entries[0].ID
		if pages > 10 {
			t.Fatalf("pagination did not terminate after %d pages", pages)
		}
	}

	if pages != 5 {
		t.Fatalf("expected 5 pages of 500 for 2500 rows, got %d", pages)
	}
	if len(collected) != total {
		t.Fatalf("expected %d collected rows, got %d", total, len(collected))
	}
	if collected[0].ID != firstID || collected[0].Command != "echo 0" {
		t.Fatalf("first entry mismatch: got %+v, want id=%d cmd='echo 0'", collected[0], firstID)
	}
	if collected[total-1].ID != lastID || collected[total-1].Command != "echo 2499" {
		t.Fatalf("last entry mismatch: got %+v, want id=%d cmd='echo 2499'", collected[total-1], lastID)
	}

	// Atomic concurrent increments of attribution counters.
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				if err := d.IncrementGuardAttribution(task.ID, "ok"); err != nil {
					t.Errorf("IncrementGuardAttribution(ok): %v", err)
				}
			}
			if err := d.IncrementGuardAttribution(task.ID, "blocked"); err != nil {
				t.Errorf("IncrementGuardAttribution(blocked): %v", err)
			}
		}()
	}
	wg.Wait()

	attrib, err := d.ListGuardAttributions(task.ID)
	if err != nil {
		t.Fatalf("ListGuardAttributions: %v", err)
	}
	if attrib["ok"] != 50 || attrib["blocked"] != 10 {
		t.Fatalf("attributions mismatch: got %v, want ok=50 blocked=10", attrib)
	}

	// Deleting the task must cascade cleanly to both tables.
	if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	var auditCount, attribCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM guard_audit_entries WHERE task_id=$1`, task.ID).Scan(&auditCount); err != nil {
		t.Fatalf("count guard_audit_entries: %v", err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM guard_attributions WHERE task_id=$1`, task.ID).Scan(&attribCount); err != nil {
		t.Fatalf("count guard_attributions: %v", err)
	}
	if auditCount != 0 || attribCount != 0 {
		t.Fatalf("expected 0 cascaded rows after task delete, got audit=%d attrib=%d", auditCount, attribCount)
	}
}
