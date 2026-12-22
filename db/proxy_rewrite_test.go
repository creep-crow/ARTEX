package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestProxyRewriteRulesGlobalAndTaskScoped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	// Register Close first so LIFO cleanups run deletes before Close.
	t.Cleanup(func() { _ = d.Close() })

	// Create two global rules.
	g1, err := d.CreateGlobalProxyRewriteRule(ProxyRewriteRuleInput{
		Name:         "Acme Auth",
		Priority:     20,
		Enabled:      true,
		ScopeType:    "exact_host",
		ScopePattern: "api.acme.com",
		Methods:      []string{"GET", "POST"},
		Section:      "request_header",
		Action:       "set",
		MatchKey:     "Authorization",
		MatchMode:    "string",
		ReplaceValue: "Bearer tok-1",
	})
	if err != nil {
		t.Fatalf("CreateGlobalProxyRewriteRule g1: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteGlobalProxyRewriteRule(g1.ID) })

	g2, err := d.CreateGlobalProxyRewriteRule(ProxyRewriteRuleInput{
		Name:         "Bounty Tag",
		Priority:     10,
		Enabled:      true,
		ScopeType:    "wildcard_host",
		ScopePattern: "*.acme.com",
		Section:      "request_header",
		Action:       "add",
		MatchKey:     "X-Bug-Bounty",
		MatchMode:    "string",
		ReplaceValue: "researcher-01",
	})
	if err != nil {
		t.Fatalf("CreateGlobalProxyRewriteRule g2: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteGlobalProxyRewriteRule(g2.ID) })

	// List global rules should order by priority ASC (g2=10 before g1=20).
	globals, err := d.ListGlobalProxyRewriteRules()
	if err != nil {
		t.Fatalf("ListGlobalProxyRewriteRules: %v", err)
	}
	var posG1, posG2 = -1, -1
	for i, r := range globals {
		if r.ID == g1.ID {
			posG1 = i
		}
		if r.ID == g2.ID {
			posG2 = i
		}
	}
	if posG1 < 0 || posG2 < 0 || posG2 >= posG1 {
		t.Fatalf("expected g2 (prio 10) before g1 (prio 20), got posG2=%d posG1=%d", posG2, posG1)
	}

	// Reorder: put g1 before g2.
	if err := d.ReorderGlobalProxyRewriteRules([]int64{g1.ID, g2.ID}); err != nil {
		t.Fatalf("ReorderGlobalProxyRewriteRules: %v", err)
	}
	globals, err = d.ListGlobalProxyRewriteRules()
	if err != nil {
		t.Fatalf("ListGlobalProxyRewriteRules after reorder: %v", err)
	}
	posG1, posG2 = -1, -1
	for i, r := range globals {
		if r.ID == g1.ID {
			posG1 = i
		}
		if r.ID == g2.ID {
			posG2 = i
		}
	}
	if posG1 < 0 || posG2 < 0 || posG1 >= posG2 {
		t.Fatalf("expected g1 before g2 after reorder, got posG1=%d posG2=%d", posG1, posG2)
	}

	// Toggle g2 off -> should disappear from ListActiveProxyRewriteRules.
	ok, err := d.ToggleGlobalProxyRewriteRule(g2.ID, false)
	if err != nil || !ok {
		t.Fatalf("ToggleGlobalProxyRewriteRule: ok=%v err=%v", ok, err)
	}

	// Create a task with an inline task-scoped rewrite rule.
	task, err := d.CreateTaskWithOptions("rewrite test task", "verify task rewrite rules", TaskCreateOptions{
		RewriteRules: []ProxyRewriteRuleInput{
			{
				Name:         "Staging Cookie",
				Priority:     10,
				Enabled:      true,
				ScopeType:    "exact_host",
				ScopePattern: "staging.acme.com",
				Section:      "request_header",
				Action:       "set",
				MatchKey:     "Cookie",
				MatchMode:    "string",
				ReplaceValue: "sid=task-a",
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	})

	taskRules, err := d.ListTaskProxyRewriteRules(task.ID)
	if err != nil {
		t.Fatalf("ListTaskProxyRewriteRules: %v", err)
	}
	if len(taskRules) != 1 || taskRules[0].MatchKey != "Cookie" {
		t.Fatalf("unexpected task rules: count=%d", len(taskRules))
	}

	// Active rules must include g1 and the task rule, but NOT disabled g2.
	active, err := d.ListActiveProxyRewriteRules()
	if err != nil {
		t.Fatalf("ListActiveProxyRewriteRules: %v", err)
	}
	foundG1, foundG2, foundTask := false, false, false
	for _, r := range active {
		if r.ID == g1.ID {
			foundG1 = true
		}
		if r.ID == g2.ID {
			foundG2 = true
		}
		if r.ID == taskRules[0].ID {
			foundTask = true
		}
	}
	if !foundG1 || foundG2 || !foundTask {
		t.Fatalf("active rules mismatch: foundG1=%v foundG2=%v foundTask=%v", foundG1, foundG2, foundTask)
	}

	// Pausing the task excludes its task-scoped rewrite rules from active snapshot.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatalf("SetPaused: %v", err)
	}
	activePaused, err := d.ListActiveProxyRewriteRules()
	if err != nil {
		t.Fatalf("ListActiveProxyRewriteRules(paused): %v", err)
	}
	for _, r := range activePaused {
		if r.ID == taskRules[0].ID {
			t.Fatalf("paused task's rewrite rule should not be active")
		}
	}
}

func TestProxyRewriteRulesTaskScopedCRUDAndIsolation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	// Register Close first so LIFO cleanups run deletes before Close.
	t.Cleanup(func() { _ = d.Close() })

	// Early return guards for non-positive task IDs.
	for _, badID := range []int64{0, -1} {
		rules, err := d.ListTaskProxyRewriteRules(badID)
		if err != nil || rules != nil {
			t.Fatalf("ListTaskProxyRewriteRules(%d) = (%v, %v), want (nil, nil)", badID, rules, err)
		}
		if _, err := d.GetTaskProxyRewriteRule(badID, 1); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("GetTaskProxyRewriteRule(%d, 1) err = %v, want sql.ErrNoRows", badID, err)
		}
		if err := d.ReorderTaskProxyRewriteRules(badID, []int64{1, 2}); err != nil {
			t.Fatalf("ReorderTaskProxyRewriteRules(%d) err = %v, want nil", badID, err)
		}
	}

	taskA, err := d.CreateTaskWithOptions("rewrite scope task A", "verify task A rewrite CRUD", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions A: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskA.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, taskA.ExplorationID)
	})

	taskB, err := d.CreateTaskWithOptions("rewrite scope task B", "verify task B rewrite isolation", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions B: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskB.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, taskB.ExplorationID)
	})

	baseInput := func(name string, prio int, val string) ProxyRewriteRuleInput {
		return ProxyRewriteRuleInput{
			Name:         name,
			Priority:     prio,
			Enabled:      true,
			ScopeType:    "exact_host",
			ScopePattern: "scope.acme.test",
			Methods:      []string{"GET"},
			Section:      "request_header",
			Action:       "set",
			MatchKey:     "X-Scope-Test",
			MatchMode:    "string",
			ReplaceValue: val,
		}
	}

	gRule, err := d.CreateGlobalProxyRewriteRule(baseInput("Global Rule", 30, "global"))
	if err != nil {
		t.Fatalf("CreateGlobalProxyRewriteRule: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteGlobalProxyRewriteRule(gRule.ID) })
	if gRule.TaskID != nil {
		t.Fatalf("global rule TaskID = %v, want nil", gRule.TaskID)
	}

	a1, err := d.CreateTaskProxyRewriteRule(taskA.ID, baseInput("TaskA Rule 1", 10, "a1"))
	if err != nil {
		t.Fatalf("CreateTaskProxyRewriteRule a1: %v", err)
	}
	if a1.TaskID == nil || *a1.TaskID != taskA.ID {
		t.Fatalf("a1 TaskID = %v, want %d", a1.TaskID, taskA.ID)
	}
	a2, err := d.CreateTaskProxyRewriteRule(taskA.ID, baseInput("TaskA Rule 2", 20, "a2"))
	if err != nil {
		t.Fatalf("CreateTaskProxyRewriteRule a2: %v", err)
	}
	b1, err := d.CreateTaskProxyRewriteRule(taskB.ID, baseInput("TaskB Rule 1", 40, "b1"))
	if err != nil {
		t.Fatalf("CreateTaskProxyRewriteRule b1: %v", err)
	}

	// Update within own scope succeeds.
	updatedG, err := d.UpdateGlobalProxyRewriteRule(gRule.ID, baseInput("Global Updated", 35, "global-v2"))
	if err != nil || updatedG.Name != "Global Updated" || updatedG.ReplaceValue != "global-v2" {
		t.Fatalf("UpdateGlobalProxyRewriteRule: got (%+v, %v)", updatedG, err)
	}
	updatedA1, err := d.UpdateTaskProxyRewriteRule(taskA.ID, a1.ID, baseInput("TaskA Rule 1 Updated", 15, "a1-v2"))
	if err != nil || updatedA1.Name != "TaskA Rule 1 Updated" || updatedA1.ReplaceValue != "a1-v2" {
		t.Fatalf("UpdateTaskProxyRewriteRule: got (%+v, %v)", updatedA1, err)
	}

	// Cross-scope updates return sql.ErrNoRows and leave target rows intact.
	if _, err := d.UpdateGlobalProxyRewriteRule(a1.ID, baseInput("Wrong", 1, "x")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateGlobalProxyRewriteRule on task rule err = %v, want sql.ErrNoRows", err)
	}
	if _, err := d.UpdateTaskProxyRewriteRule(taskA.ID, gRule.ID, baseInput("Wrong", 1, "x")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateTaskProxyRewriteRule on global rule err = %v, want sql.ErrNoRows", err)
	}
	if _, err := d.UpdateTaskProxyRewriteRule(taskA.ID, b1.ID, baseInput("Wrong", 1, "x")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateTaskProxyRewriteRule on taskB rule err = %v, want sql.ErrNoRows", err)
	}

	// Toggle within own scope succeeds; cross-scope toggles return false.
	if ok, err := d.ToggleGlobalProxyRewriteRule(a1.ID, false); err != nil || ok {
		t.Fatalf("ToggleGlobalProxyRewriteRule on task rule = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := d.ToggleTaskProxyRewriteRule(taskA.ID, gRule.ID, false); err != nil || ok {
		t.Fatalf("ToggleTaskProxyRewriteRule on global rule = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := d.ToggleTaskProxyRewriteRule(taskA.ID, b1.ID, false); err != nil || ok {
		t.Fatalf("ToggleTaskProxyRewriteRule on taskB rule = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := d.ToggleTaskProxyRewriteRule(taskA.ID, a1.ID, false); err != nil || !ok {
		t.Fatalf("ToggleTaskProxyRewriteRule on a1 = (%v, %v), want (true, nil)", ok, err)
	}

	// Reorder within taskA only changes taskA rules, leaving global and taskB priorities intact.
	if err := d.ReorderTaskProxyRewriteRules(taskA.ID, []int64{a2.ID, a1.ID, gRule.ID, b1.ID}); err != nil {
		t.Fatalf("ReorderTaskProxyRewriteRules: %v", err)
	}
	taskARules, err := d.ListTaskProxyRewriteRules(taskA.ID)
	if err != nil {
		t.Fatalf("ListTaskProxyRewriteRules(taskA): %v", err)
	}
	if len(taskARules) != 2 || taskARules[0].ID != a2.ID || taskARules[0].Priority != 10 || taskARules[1].ID != a1.ID || taskARules[1].Priority != 20 || taskARules[1].Enabled {
		t.Fatalf("unexpected taskA rules after reorder/toggle: %+v", taskARules)
	}
	taskBRules, err := d.ListTaskProxyRewriteRules(taskB.ID)
	if err != nil || len(taskBRules) != 1 || taskBRules[0].Priority != 40 || !taskBRules[0].Enabled {
		t.Fatalf("taskB rule should be unaffected, got (%+v, %v)", taskBRules, err)
	}

	// Cross-scope deletes return false; in-scope delete returns true then false.
	if deleted, err := d.DeleteGlobalProxyRewriteRule(a1.ID); err != nil || deleted {
		t.Fatalf("DeleteGlobalProxyRewriteRule on task rule = (%v, %v), want (false, nil)", deleted, err)
	}
	if deleted, err := d.DeleteTaskProxyRewriteRule(taskA.ID, gRule.ID); err != nil || deleted {
		t.Fatalf("DeleteTaskProxyRewriteRule on global rule = (%v, %v), want (false, nil)", deleted, err)
	}
	if deleted, err := d.DeleteTaskProxyRewriteRule(taskA.ID, b1.ID); err != nil || deleted {
		t.Fatalf("DeleteTaskProxyRewriteRule on taskB rule = (%v, %v), want (false, nil)", deleted, err)
	}
	if deleted, err := d.DeleteTaskProxyRewriteRule(taskA.ID, a1.ID); err != nil || !deleted {
		t.Fatalf("DeleteTaskProxyRewriteRule(a1) = (%v, %v), want (true, nil)", deleted, err)
	}
	if deleted, err := d.DeleteTaskProxyRewriteRule(taskA.ID, a1.ID); err != nil || deleted {
		t.Fatalf("second DeleteTaskProxyRewriteRule(a1) = (%v, %v), want (false, nil)", deleted, err)
	}

	// GetGlobalProxyRewriteRule / GetTaskProxyRewriteRule in-scope lookup and cross-scope isolation.
	gotG, err := d.GetGlobalProxyRewriteRule(gRule.ID)
	if err != nil || gotG.ID != gRule.ID || gotG.TaskID != nil {
		t.Fatalf("GetGlobalProxyRewriteRule(%d) = (id=%d, taskID=%v, err=%v)", gRule.ID, gotG.ID, gotG.TaskID, err)
	}
	gotA2, err := d.GetTaskProxyRewriteRule(taskA.ID, a2.ID)
	if err != nil || gotA2.ID != a2.ID || gotA2.TaskID == nil || *gotA2.TaskID != taskA.ID {
		t.Fatalf("GetTaskProxyRewriteRule(%d, %d) = (id=%d, taskID=%v, err=%v)", taskA.ID, a2.ID, gotA2.ID, gotA2.TaskID, err)
	}
	if _, err := d.GetGlobalProxyRewriteRule(a2.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetGlobalProxyRewriteRule on task rule err = %v, want sql.ErrNoRows", err)
	}
	if _, err := d.GetTaskProxyRewriteRule(taskA.ID, gRule.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetTaskProxyRewriteRule on global rule err = %v, want sql.ErrNoRows", err)
	}
	if _, err := d.GetTaskProxyRewriteRule(taskA.ID, b1.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetTaskProxyRewriteRule on taskB rule err = %v, want sql.ErrNoRows", err)
	}
}

func TestProxyRewriteRuleJSONOmitsRawValues(t *testing.T) {
	const (
		syntheticPattern = "SYNTHETIC_DB_PATTERN_PLACEHOLDER"
		syntheticValue   = "SYNTHETIC_DB_VALUE_PLACEHOLDER"
	)
	rule := ProxyRewriteRule{
		ID:           42,
		Name:         "Synthetic Auth",
		Section:      "request_header",
		Action:       "replace",
		MatchKey:     "Authorization",
		MatchMode:    "string",
		MatchPattern: syntheticPattern,
		ReplaceValue: syntheticValue,
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("json.Marshal(ProxyRewriteRule): %v", err)
	}
	jsonStr := string(raw)
	if strings.Contains(jsonStr, syntheticPattern) || strings.Contains(jsonStr, syntheticValue) {
		t.Fatalf("ProxyRewriteRule JSON unexpectedly serialized raw pattern/value fields")
	}
	if strings.Contains(jsonStr, `"match_pattern"`) || strings.Contains(jsonStr, `"replace_value"`) {
		t.Fatalf("ProxyRewriteRule JSON unexpectedly included match_pattern or replace_value keys")
	}
}
