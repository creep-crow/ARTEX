package db

import (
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
		t.Fatalf("unexpected task rules: %+v", taskRules)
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
