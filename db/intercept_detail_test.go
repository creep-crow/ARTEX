package db

import (
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestInterceptDetails(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	create := func(t *testing.T, audit *InterceptAudit) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, "approval-detail-test", "test", "Write", []byte(`{"path":"report.md"}`), "[模型] 请确认", audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	t.Run("legacy and lazy payload", func(t *testing.T) {
		id := create(t, nil)
		got, err := d.GetInterceptDetail(id)
		if err != nil || got == nil || got.Audit != nil {
			t.Fatalf("legacy: %+v %v", got, err)
		}
		create(t, &InterceptAudit{UserMessage: "snapshot-only-marker", InitialAction: "ask"})
		items, err := d.ListTaskIntercepts("approval-detail-test")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(items)
		if strings.Contains(string(raw), "snapshot-only-marker") || strings.Contains(string(raw), `"audit"`) {
			t.Fatal("snapshot leaked into list response")
		}
		missing, err := d.GetInterceptDetail(-1)
		if err != nil || missing != nil {
			t.Fatal("missing record not reported")
		}
	})
	t.Run("decision race and exact output", func(t *testing.T) {
		id := create(t, &InterceptAudit{RunID: "run", ToolUseID: "call", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started"})
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				ok, err := d.ResolveIntercept(id, "allowed", "allow", "人工允许执行")
				if err != nil {
					t.Error(err)
				}
				if ok {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("%d decisions won", wins.Load())
		}
		ok, err := d.ResolveIntercept(id, "timeout", "deny", "late timeout")
		if err != nil || ok {
			t.Fatal("timeout overwrote decision")
		}
		if err := d.CompleteIntercept(id, "different-run", "call", "succeeded", "WRONG", false); err != nil {
			t.Fatal(err)
		}
		got, _ := d.GetInterceptDetail(id)
		if got.Audit.Output != "" {
			t.Fatal("cross-run result attached")
		}
		if err := d.CompleteIntercept(id, "run", "call", "failed", "permission denied", true); err != nil {
			t.Fatal(err)
		}
		got, err = d.GetInterceptDetail(id)
		if err != nil || got.Status != "allowed" || got.Audit.InitialAction != "ask" || got.Audit.ExecutionStatus != "failed" || !got.Audit.OutputTruncated {
			t.Fatalf("wrong details: %+v %v", got, err)
		}
		if err := d.CompleteIntercept(id, "run", "call", "succeeded", "late duplicate", false); err != nil {
			t.Fatal(err)
		}
		got, _ = d.GetInterceptDetail(id)
		if got.Audit.Output != "permission denied" {
			t.Fatal("duplicate result rewrote output")
		}
	})
	t.Run("denied output and timeout allow", func(t *testing.T) {
		id := create(t, &InterceptAudit{RunID: "run", ToolUseID: "call", ExecutionStatus: "not_started"})
		if _, err := d.ResolveIntercept(id, "denied", "deny", "人工拒绝"); err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteIntercept(id, "run", "call", "failed", "Blocked by hook", false); err != nil {
			t.Fatal(err)
		}
		got, _ := d.GetInterceptDetail(id)
		if got.Audit.ExecutionStatus != "not_executed" || got.Audit.Output != "" {
			t.Fatal("denial presented as executed")
		}
		id = create(t, &InterceptAudit{RunID: "run2", ToolUseID: "call2", Correlation: "exact", InitialAction: "ask"})
		if _, err := d.ResolveIntercept(id, "timeout", "allow", "超时允许"); err != nil {
			t.Fatal(err)
		}
		if err := d.CompleteIntercept(id, "run2", "call2", "succeeded", "ok", false); err != nil {
			t.Fatal(err)
		}
		got, _ = d.GetInterceptDetail(id)
		if got.Status != "timeout" || got.Audit.EffectiveAction != "allow" || got.Audit.ExecutionStatus != "succeeded" {
			t.Fatal("timeout action lost")
		}
	})
	t.Run("archive compatibility", func(t *testing.T) {
		for _, legacy := range []bool{true, false} {
			id := create(t, &InterceptAudit{InitialAction: "ask", ExecutionStatus: "not_started"})
			var raw []byte
			if err := d.QueryRow(`SELECT row_to_json(ip) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var row map[string]any
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			if legacy {
				delete(row, "audit")
				delete(row, "decision_source")
			}
			archived, _ := json.Marshal([]map[string]any{row})
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := restoreInterceptRows(tx, archived); err != nil {
				t.Fatalf("legacy=%t: %v", legacy, err)
			}
			var status, source string
			var auditJSON []byte
			if err := tx.QueryRow(`SELECT status, decision_source, audit FROM intercept_pending WHERE id=$1`, id).Scan(&status, &source, &auditJSON); err != nil {
				t.Fatal(err)
			}
			if status != "timeout" || source != "model" {
				t.Fatalf("restored %s/%s", status, source)
			}
			if legacy && len(auditJSON) > 0 {
				t.Fatal("fabricated legacy audit")
			}
			if !legacy {
				var a InterceptAudit
				if err := json.Unmarshal(auditJSON, &a); err != nil {
					t.Fatal(err)
				}
				if a.InitialAction != "ask" || a.EffectiveAction != "deny" || a.ExecutionStatus != "not_executed" {
					t.Fatalf("restored audit: %+v", a)
				}
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("deleted rule and conversation during archive restore", func(t *testing.T) {
		for _, legacy := range []bool{true, false} {
			rule, err := d.CreateInterceptRule("temp-restore-rule", "tool_input", "string", "rm", "deny", "blocked", 10, true, false, 60, "deny")
			if err != nil {
				t.Fatal(err)
			}
			conv, err := d.CreateConversation("temp-restore-conv", "main", nil)
			if err != nil {
				t.Fatal(err)
			}
			var audit *InterceptAudit
			if !legacy {
				audit = &InterceptAudit{InitialAction: "deny", RuleName: rule.Name, ExecutionStatus: "not_executed"}
			}
			id, err := d.CreateDecidedIntercept(rule.ID, conv.ID, "restore-missing-fk", "agent", "bash", []byte(`{"cmd":"rm"}`), "denied", "blocked", audit)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id)
				_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
				_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
			})
			var raw []byte
			if err := d.QueryRow(`SELECT row_to_json(ip) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var row map[string]any
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			if legacy {
				delete(row, "audit")
				delete(row, "decision_source")
				delete(row, "decided_by_id")
				delete(row, "decided_by_email")
				delete(row, "decided_by_role")
				delete(row, "decision_justification")
				delete(row, "decided_by")
				delete(row, "resolution_type")
				delete(row, "rationale")
			}
			archived, _ := json.Marshal([]map[string]any{row})
			// Hard-delete the rule row directly to exercise missing-FK archive restore
			// fallback (DeleteInterceptRule performs soft-delete revocation).
			if _, err := d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID); err != nil {
				t.Fatal(err)
			}
			if err := d.DeleteConversation(conv.ID); err != nil {
				t.Fatal(err)
			}
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			warnings, err := restoreInterceptRows(tx, archived)
			if err != nil {
				t.Fatalf("legacy=%t: restore failed: %v", legacy, err)
			}
			if len(warnings) != 2 {
				t.Fatalf("legacy=%t: expected 2 warnings, got %v", legacy, warnings)
			}
			var ruleID, convID sql.NullInt64
			var source string
			var auditJSON []byte
			if err := tx.QueryRow(`SELECT rule_id, conversation_id, decision_source, audit FROM intercept_pending WHERE id=$1`, id).
				Scan(&ruleID, &convID, &source, &auditJSON); err != nil {
				t.Fatal(err)
			}
			if ruleID.Valid || convID.Valid {
				t.Fatalf("legacy=%t: expected NULL FKs, got rule_id=%v conv_id=%v", legacy, ruleID, convID)
			}
			if source != "rule" {
				t.Fatalf("legacy=%t: expected decision_source=rule, got %q", legacy, source)
			}
			var gotAudit InterceptAudit
			if err := json.Unmarshal(auditJSON, &gotAudit); err != nil {
				t.Fatalf("legacy=%t: unmarshal audit: %v", legacy, err)
			}
			if gotAudit.OriginalRuleID != rule.ID || gotAudit.OriginalConversationID != conv.ID {
				t.Fatalf("legacy=%t: preserved IDs mismatch: %+v", legacy, gotAudit)
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("deleted rule and conversation preserve both original IDs and approver identity on restore", func(t *testing.T) {
		rule, err := d.CreateInterceptRule("temp-restore-actor-rule", "tool_input", "string", "rm", "ask", "confirm rm", 10, true, false, 60, "deny")
		if err != nil {
			t.Fatal(err)
		}
		conv, err := d.CreateConversation("temp-restore-actor-conv", "main", nil)
		if err != nil {
			t.Fatal(err)
		}
		audit := &InterceptAudit{
			InitialAction:   "ask",
			RuleName:        rule.Name,
			ExecutionStatus: "not_started",
		}
		id, err := d.CreateInterceptPending(rule.ID, conv.ID, "restore-actor-metadata", "agent", "bash", []byte(`{"cmd":"rm -rf /tmp/test"}`), "confirm rm", audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id)
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
			_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
		})
		actor := InterceptDecisionActor{
			ID:            "usr-restore-reviewer-01",
			Email:         "reviewer.restore@example.invalid",
			Role:          RoleReviewer,
			Justification: "Verified destructive command rejected during review",
		}
		ok, err := d.ResolveInterceptWithActor(id, "denied", "deny", "人工拒绝执行", actor)
		if err != nil || !ok {
			t.Fatalf("ResolveInterceptWithActor: ok=%t err=%v", ok, err)
		}

		var raw []byte
		if err := d.QueryRow(`SELECT row_to_json(ip) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		archived, err := json.Marshal([]map[string]any{row})
		if err != nil {
			t.Fatal(err)
		}

		// Hard-delete the rule row directly to exercise missing-FK archive restore
		// fallback (DeleteInterceptRule performs soft-delete revocation).
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.DeleteConversation(conv.ID); err != nil {
			t.Fatal(err)
		}

		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		warnings, err := restoreInterceptRows(tx, archived)
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("restoreInterceptRows failed: %v", err)
		}
		if len(warnings) != 2 {
			_ = tx.Rollback()
			t.Fatalf("expected 2 warnings, got %v", warnings)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}

		detail, err := d.GetInterceptDetail(id)
		if err != nil || detail == nil {
			t.Fatalf("GetInterceptDetail after restore: detail=%+v err=%v", detail, err)
		}
		if detail.RuleID != nil || detail.ConversationID != nil {
			t.Fatalf("expected NULL FKs after restore, got rule_id=%v conv_id=%v", detail.RuleID, detail.ConversationID)
		}
		if detail.DecidedByID != actor.ID || detail.DecidedByEmail != actor.Email || detail.DecidedByRole != actor.Role || detail.DecisionJustification != actor.Justification {
			t.Fatalf("top-level approver attribution lost on restore: %+v", detail.InterceptPending)
		}
		if detail.Audit == nil {
			t.Fatal("expected non-nil audit after restore")
		}
		if detail.Audit.OriginalRuleID != rule.ID || detail.Audit.OriginalConversationID != conv.ID {
			t.Fatalf("original IDs mismatch after restore: %+v", detail.Audit)
		}
		if detail.Audit.DecidedByID != actor.ID ||
			detail.Audit.DecidedByEmail != actor.Email ||
			detail.Audit.DecidedByRole != actor.Role ||
			detail.Audit.DecisionJustification != actor.Justification ||
			detail.Audit.DecidedAt == nil {
			t.Fatalf("audit approver attribution lost on restore: %+v", detail.Audit)
		}
	})
}

func TestInterceptRetentionAndMigration(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	t.Run("idempotent migration from cascade to set null", func(t *testing.T) {
		conv, err := d.CreateConversation("test", "migration-conv", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
		id, err := d.CreateInterceptPending(0, conv.ID, "", "test", "Bash", []byte(`{"command":"id"}`), "review", &InterceptAudit{InitialAction: "ask", ExecutionStatus: "not_started"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })

		// Simulate a legacy database that still has ON DELETE CASCADE.
		if _, err := d.Exec(`ALTER TABLE intercept_pending DROP CONSTRAINT IF EXISTS intercept_pending_conversation_id_fkey`); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`ALTER TABLE intercept_pending ADD CONSTRAINT intercept_pending_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE`); err != nil {
			t.Fatal(err)
		}

		// Re-opening runs schemaSQL idempotently and migrates the FK to ON DELETE SET NULL.
		d2, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		_ = d2.Close()

		var delType string
		if err := d.QueryRow(`SELECT confdeltype::text FROM pg_constraint WHERE conrelid='intercept_pending'::regclass AND confrelid='conversations'::regclass AND contype='f'`).Scan(&delType); err != nil {
			t.Fatal(err)
		}
		if delType != "n" {
			t.Fatalf("expected ON DELETE SET NULL ('n'), got %q", delType)
		}
		// Existing row must remain intact after migration.
		got, err := d.GetInterceptDetail(id)
		if err != nil || got == nil || got.ConversationID == nil || *got.ConversationID != conv.ID {
			t.Fatalf("existing row lost or altered during migration: %+v %v", got, err)
		}
	})

	t.Run("retain approval on conversation and rule delete with snapshot fallback", func(t *testing.T) {
		conv, err := d.CreateConversation("pentest", "Synthetic Governance Conversation", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

		rule, err := d.CreateInterceptRule("Synthetic Ask Rule", "tool_name", "string", "Bash", "ask", "Synthetic approval required", 50, true, true, 60, "deny")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

		audit := &InterceptAudit{
			RunID:           "run-synth",
			ToolUseID:       "call-synth",
			Correlation:     "exact",
			InitialAction:   "ask",
			InitialReason:   "Synthetic approval required",
			ExecutionStatus: "not_started",
		}
		approvalID, err := d.CreateInterceptPending(rule.ID, conv.ID, "", "pentest", "Bash", []byte(`{"command":"whoami"}`), "Synthetic approval required", audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, approvalID) })

		// Delete the parent conversation; approval row must be retained with conversation_id = NULL.
		if err := d.DeleteConversation(conv.ID); err != nil {
			t.Fatal(err)
		}
		detail, err := d.GetInterceptDetail(approvalID)
		if err != nil || detail == nil {
			t.Fatalf("approval row lost after conversation delete: %+v %v", detail, err)
		}
		if detail.ConversationID != nil {
			t.Fatalf("expected conversation_id NULL after conversation delete, got %v", *detail.ConversationID)
		}
		if detail.ConvTitle != "Synthetic Governance Conversation" || detail.ConvAgentKey != "pentest" {
			t.Fatalf("expected preserved conversation snapshot, got title=%q agent=%q", detail.ConvTitle, detail.ConvAgentKey)
		}
		if detail.Audit == nil || detail.Audit.ConversationID == nil || *detail.Audit.ConversationID != conv.ID {
			t.Fatalf("expected audit conversation snapshot %d, got %+v", conv.ID, detail.Audit)
		}

		// Active pending query must still return unresolved asks when conversation_id is NULL.
		pendingRows, err := d.ListPendingIntercepts()
		if err != nil {
			t.Fatal(err)
		}
		foundPending := false
		for _, p := range pendingRows {
			if p.ID == approvalID {
				foundPending = true
				if p.ConversationID != nil {
					t.Fatalf("expected nil ConversationID in pending list, got %v", *p.ConversationID)
				}
			}
		}
		if !foundPending {
			t.Fatalf("pending approval %d missing from ListPendingIntercepts after conversation delete", approvalID)
		}

		// Soft-delete revocation via DeleteInterceptRule preserves rule_id and metadata.
		if err := d.DeleteInterceptRule(rule.ID); err != nil {
			t.Fatal(err)
		}
		detail, err = d.GetInterceptDetail(approvalID)
		if err != nil || detail == nil {
			t.Fatalf("approval detail failed after rule revocation: %+v %v", detail, err)
		}
		if detail.RuleID == nil || *detail.RuleID != rule.ID {
			t.Fatalf("expected rule_id %d preserved after soft-delete revocation, got %v", rule.ID, detail.RuleID)
		}
		if detail.RuleName != "Synthetic Ask Rule" {
			t.Fatalf("expected preserved rule_name 'Synthetic Ask Rule', got %q", detail.RuleName)
		}
		if detail.Audit == nil || detail.Audit.RuleName != "Synthetic Ask Rule" || detail.Audit.ConfigDigest == "" {
			t.Fatalf("expected preserved audit rule snapshot and config_digest, got %+v", detail.Audit)
		}

		// Even if the rule row is hard-deleted directly in SQL, ON DELETE SET NULL
		// clears rule_id while rule_name and config_digest remain visible via snapshot fallback.
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE id = $1`, rule.ID); err != nil {
			t.Fatal(err)
		}
		detail, err = d.GetInterceptDetail(approvalID)
		if err != nil || detail == nil {
			t.Fatalf("approval detail failed after direct SQL rule delete: %+v %v", detail, err)
		}
		if detail.RuleID != nil {
			t.Fatalf("expected rule_id NULL after direct SQL rule delete, got %v", *detail.RuleID)
		}
		if detail.RuleName != "Synthetic Ask Rule" {
			t.Fatalf("expected preserved rule_name 'Synthetic Ask Rule' after SQL delete, got %q", detail.RuleName)
		}
		if detail.Audit == nil || detail.Audit.RuleName != "Synthetic Ask Rule" || detail.Audit.ConfigDigest == "" {
			t.Fatalf("expected preserved audit rule snapshot and config_digest after SQL delete, got %+v", detail.Audit)
		}

		// List queries must also project the preserved snapshot fields.
		listed, err := d.ListAllIntercepts(50)
		if err != nil {
			t.Fatal(err)
		}
		foundList := false
		for _, row := range listed {
			if row.ID == approvalID {
				foundList = true
				if row.ConvTitle != "Synthetic Governance Conversation" || row.RuleName != "Synthetic Ask Rule" {
					t.Fatalf("list projection lost snapshot fields: %+v", row)
				}
			}
		}
		if !foundList {
			t.Fatalf("approval %d missing from ListAllIntercepts", approvalID)
		}
	})
}
