package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestInterceptAuditAndFilters(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	scope := "approval-audit-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	rule, err := d.CreateInterceptRule("audit fixture", "tool_name", "string", "Bash", "ask", "rule msg", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	t.Run("auto and manual resolution types with audit mirroring", func(t *testing.T) {
		autoAllowID, err := d.CreateDecidedIntercept(rule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"ls"}`), "allowed", "auto allow", &InterceptAudit{InitialAction: "allow", ExecutionStatus: "awaiting_result"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.GetInterceptDetail(autoAllowID)
		if err != nil || got == nil {
			t.Fatalf("get auto allow: %v", err)
		}
		if got.ResolutionType != ResolutionAutoAllowed || got.Audit == nil || got.Audit.ResolutionType != ResolutionAutoAllowed {
			t.Fatalf("unexpected auto allow resolution: row=%+v audit=%+v", got.InterceptApprovalRow, got.Audit)
		}

		autoDenyID, err := d.CreateDecidedIntercept(0, 0, scope, "worker", "Write", []byte(`{"path":"x"}`), "denied", "[模型] blocked", &InterceptAudit{InitialAction: "deny", ExecutionStatus: "not_executed"})
		if err != nil {
			t.Fatal(err)
		}
		got, err = d.GetInterceptDetail(autoDenyID)
		if err != nil || got == nil || got.ResolutionType != ResolutionAutoDenied {
			t.Fatalf("unexpected auto deny: %+v %v", got, err)
		}

		humanID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"echo synthetic-governance-check"}`), "rule ask", &InterceptAudit{
			RunID: "r1", ToolUseID: "t1", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
		})
		if err != nil {
			t.Fatal(err)
		}
		ok, err := d.ResolveInterceptAudit(humanID, "allowed", "allow", "Verified read-only check", ResolutionHumanApproved, "synthetic-reviewer-01", "Verified read-only check")
		if err != nil || !ok {
			t.Fatalf("resolve human approved: ok=%v err=%v", ok, err)
		}
		// Repeat decision must be rejected atomically without mutating stored fields.
		ok, err = d.ResolveInterceptAudit(humanID, "denied", "deny", "overwrite attempt", ResolutionHumanDenied, "attacker", "overwrite attempt")
		if err != nil || ok {
			t.Fatalf("repeat resolve should fail: ok=%v err=%v", ok, err)
		}
		got, err = d.GetInterceptDetail(humanID)
		if err != nil || got == nil {
			t.Fatalf("get human approved: %v", err)
		}
		if got.Status != "allowed" || got.ResolutionType != ResolutionHumanApproved || got.DecidedBy != "synthetic-reviewer-01" || got.Rationale != "Verified read-only check" {
			t.Fatalf("human row mismatch: %+v", got.InterceptApprovalRow)
		}
		if got.Audit == nil || got.Audit.ResolutionType != ResolutionHumanApproved || got.Audit.DecidedBy != "synthetic-reviewer-01" || got.Audit.Rationale != "Verified read-only check" || got.Audit.DecisionReason != "Verified read-only check" {
			t.Fatalf("human audit mirror mismatch: %+v", got.Audit)
		}

		cancelID, err := d.CreateInterceptPending(rule.ID, 0, scope, "worker", "Read", []byte(`{"path":"a"}`), "rule ask", &InterceptAudit{InitialAction: "ask", ExecutionStatus: "not_started"})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := d.ResolveInterceptAudit(cancelID, "denied", "deny", "工作已取消", ResolutionCanceled, "", ""); err != nil || !ok {
			t.Fatalf("resolve canceled: ok=%v err=%v", ok, err)
		}
		got, err = d.GetInterceptDetail(cancelID)
		if err != nil || got == nil || got.ResolutionType != ResolutionCanceled {
			t.Fatalf("canceled mismatch: %+v %v", got, err)
		}
	})

	t.Run("multi-facet filters and export limit", func(t *testing.T) {
		baseTime := time.Date(2030, 5, 10, 12, 0, 0, 0, time.UTC)
		t1 := baseTime
		t2 := baseTime.Add(2 * time.Hour)
		t3 := baseTime.Add(4 * time.Hour)

		id1, err := d.CreateInterceptPending(rule.ID, 0, scope, "w", "Bash", []byte(`{"command":"echo 1"}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := d.ResolveInterceptAudit(id1, "allowed", "allow", "window hit", ResolutionHumanApproved, "auditor-a", "window hit"); err != nil || !ok {
			t.Fatalf("resolve id1: %v", err)
		}
		id2, err := d.CreateInterceptPending(rule.ID, 0, scope, "w", "Bash", []byte(`{"command":"echo 2"}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := d.ResolveInterceptAudit(id2, "denied", "deny", "denied hit", ResolutionHumanDenied, "auditor-b", "denied hit"); err != nil || !ok {
			t.Fatalf("resolve id2: %v", err)
		}
		id3, err := d.CreateInterceptPending(rule.ID, 0, scope, "w", "Write", []byte(`{"path":"b"}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := d.ResolveInterceptAudit(id3, "allowed", "allow", "outside tool", ResolutionHumanApproved, "auditor-a", "outside tool"); err != nil || !ok {
			t.Fatalf("resolve id3: %v", err)
		}

		for _, u := range []struct {
			id int64
			ts time.Time
		}{{id1, t2}, {id2, t2}, {id3, t3}} {
			if _, err := d.Exec(`UPDATE intercept_pending SET created_at=$2 WHERE id=$1`, u.id, u.ts); err != nil {
				t.Fatal(err)
			}
		}

		from := t1
		to := t2.Add(time.Minute)
		filter := InterceptApprovalFilter{
			ResolutionType: ResolutionHumanApproved,
			ToolName:       "Bash",
			DecidedBy:      "auditor-a",
			From:           &from,
			To:             &to,
		}
		rows, total, err := d.ListTaskInterceptsPage(scope, 1, 20, filter)
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 || len(rows) != 1 || rows[0].ID != id1 {
			t.Fatalf("filtered rows=%+v total=%d want id=%d", rows, total, id1)
		}

		exported, err := d.ListInterceptsForExport(scope, InterceptApprovalFilter{ToolName: "Bash"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(exported) != 1 {
			t.Fatalf("export limit cap failed: got %d want 1", len(exported))
		}
	})

	t.Run("legacy archive missing new audit columns restores cleanly", func(t *testing.T) {
		id, err := d.CreateInterceptPending(rule.ID, 0, scope, "w", "Bash", []byte(`{"command":"pwd"}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := d.QueryRow(`SELECT row_to_json(ip) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		delete(row, "decided_by")
		delete(row, "resolution_type")
		delete(row, "rationale")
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
			t.Fatalf("restore legacy archive failed: %v", err)
		}
		var status, resType, decidedBy, rationale string
		if err := tx.QueryRow(`SELECT status, resolution_type, decided_by, rationale FROM intercept_pending WHERE id=$1`, id).Scan(&status, &resType, &decidedBy, &rationale); err != nil {
			t.Fatal(err)
		}
		if status != "timeout" || resType != ResolutionTimeout || decidedBy != "" || rationale != "" {
			t.Fatalf("unexpected restored columns: status=%q resType=%q decidedBy=%q rationale=%q", status, resType, decidedBy, rationale)
		}
	})

	t.Run("synthetic approval projection exposes effective_action, attribution, and revoked rule metadata", func(t *testing.T) {
		ctx := t.Context()
		synthRule, err := d.CreateInterceptRuleAudited(
			ctx, "SYNTH-RULE-7001", "tool_name", "string", "Bash", "ask", "Synthetic rule requiring review",
			10, true, true, 30, "deny",
			GovernanceAuditInput{Actor: "admin-synth@example.invalid", ActorRole: RoleAdmin, Reason: "seed SYNTH-RULE-7001"},
		)
		if err != nil {
			t.Fatalf("create SYNTH-RULE-7001: %v", err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, synthRule.ID) })

		// SYNTH-APR-9002: human-approved under SYNTH-RULE-7001, then backing rule is revoked.
		apr9002, err := d.CreateInterceptPending(synthRule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"echo SYNTH-APR-9002"}`), "SYNTH-APR-9002", &InterceptAudit{
			RunID: "run-9002", ToolUseID: "call-9002", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
		})
		if err != nil {
			t.Fatal(err)
		}
		ok, err := d.ResolveInterceptWithActorContext(ctx, apr9002, "allowed", "allow", "Approved synthetic fixture SYNTH-APR-9002", InterceptDecisionActor{
			ID: "usr-synth-rev-01", Email: "reviewer-01@example.invalid", Role: RoleReviewer,
			DecidedBy: "reviewer-01@example.invalid", ResolutionType: ResolutionHumanApproved,
			Rationale: "Approved synthetic fixture SYNTH-APR-9002",
		})
		if err != nil || !ok {
			t.Fatalf("resolve SYNTH-APR-9002: ok=%v err=%v", ok, err)
		}

		// Revoke backing rule SYNTH-RULE-7001 after approval.
		revokedRule, err := d.RevokeInterceptRuleAudited(ctx, synthRule.ID, GovernanceAuditInput{
			Actor: "admin-synth@example.invalid", ActorRole: RoleAdmin, Reason: "Retired synthetic rule SYNTH-RULE-7001",
		})
		if err != nil {
			t.Fatalf("revoke SYNTH-RULE-7001: %v", err)
		}

		// SYNTH-APR-9004: timeout resolving to effective_action=deny.
		apr9004, err := d.CreateInterceptPending(synthRule.ID, 0, scope, "worker", "Bash", []byte(`{"command":"echo SYNTH-APR-9004"}`), "SYNTH-APR-9004", &InterceptAudit{
			RunID: "run-9004", ToolUseID: "call-9004", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
		})
		if err != nil {
			t.Fatal(err)
		}
		ok, err = d.ResolveInterceptContext(ctx, apr9004, "timeout", "deny", "Approval window expired (SYNTH-APR-9004)")
		if err != nil || !ok {
			t.Fatalf("resolve SYNTH-APR-9004 timeout: ok=%v err=%v", ok, err)
		}

		// SYNTH-APR-9005: already decided record cannot be revoked/overwritten under default PQ-4 gate.
		ok, err = d.ResolveInterceptWithActorContext(ctx, apr9002, "denied", "deny", "SYNTH-APR-9005 revocation attempt", InterceptDecisionActor{
			ID: "usr-synth-adm-01", Email: "admin-synth@example.invalid", Role: RoleAdmin,
			DecidedBy: "admin-synth@example.invalid", ResolutionType: ResolutionHumanDenied,
			Rationale: "SYNTH-APR-9005 revocation attempt",
		})
		if err != nil || ok {
			t.Fatalf("PQ-4 immutability violated for already decided record: ok=%v err=%v", ok, err)
		}
		if err := ValidateApprovalDecisionRevocationMode(ApprovalDecisionRevocationModeImmutable); err != nil {
			t.Fatalf("expected immutable mode to be valid: %v", err)
		}
		if err := ValidateApprovalDecisionRevocationMode("enabled"); err == nil {
			t.Fatal("expected non-immutable revocation mode to be rejected under PQ-4 gate")
		}

		// Verify list projection includes effective_action and backing-rule revocation metadata.
		rows, err := d.ListTaskIntercepts(scope)
		if err != nil {
			t.Fatal(err)
		}
		byID := map[int64]InterceptApprovalRow{}
		for _, r := range rows {
			byID[r.ID] = r
		}

		r9002, found := byID[apr9002]
		if !found {
			t.Fatalf("SYNTH-APR-9002 (%d) missing from ListTaskIntercepts", apr9002)
		}
		if r9002.Status != "allowed" || r9002.EffectiveAction != "allow" ||
			r9002.DecidedByRole != RoleReviewer || r9002.DecidedByID != "usr-synth-rev-01" ||
			r9002.RuleStatus != "revoked" || r9002.RuleRevokedAt == nil ||
			r9002.RuleRevokedBy != "admin-synth@example.invalid" ||
			r9002.RuleRevocationReason != "Retired synthetic rule SYNTH-RULE-7001" {
			t.Fatalf("SYNTH-APR-9002 projection mismatch: %+v (revokedRule=%+v)", r9002, revokedRule)
		}

		r9004, found := byID[apr9004]
		if !found {
			t.Fatalf("SYNTH-APR-9004 (%d) missing from ListTaskIntercepts", apr9004)
		}
		if r9004.Status != "timeout" || r9004.EffectiveAction != "deny" {
			t.Fatalf("SYNTH-APR-9004 timeout projection mismatch: status=%q effective_action=%q", r9004.Status, r9004.EffectiveAction)
		}

		// Verify GetInterceptDetail returns identical enriched projection.
		det9002, err := d.GetInterceptDetail(apr9002)
		if err != nil || det9002 == nil {
			t.Fatalf("GetInterceptDetail(SYNTH-APR-9002): %v", err)
		}
		if det9002.Status != "allowed" || det9002.RuleStatus != "revoked" || det9002.RuleRevokedAt == nil || det9002.RuleRevokedBy != "admin-synth@example.invalid" || det9002.EffectiveAction != "allow" {
			t.Fatalf("GetInterceptDetail(SYNTH-APR-9002) mismatch: %+v", det9002.InterceptApprovalRow)
		}

		// Verify GetInterceptPending returns #97's enriched InterceptApprovalRow projection.
		one9002, err := d.GetInterceptPending(apr9002)
		if err != nil || one9002 == nil {
			t.Fatalf("GetInterceptPending(SYNTH-APR-9002): %v", err)
		}
		if one9002.RuleName != "SYNTH-RULE-7001" || one9002.EffectiveAction != "allow" ||
			one9002.RuleStatus != "revoked" || one9002.RuleRevokedAt == nil ||
			one9002.RuleRevokedBy != "admin-synth@example.invalid" ||
			one9002.RuleRevocationReason != "Retired synthetic rule SYNTH-RULE-7001" {
			t.Fatalf("GetInterceptPending(SYNTH-APR-9002) mismatch: %+v", one9002)
		}
	})
}

func TestGetInterceptPendingReturnsApprovalRow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	scope := "approval-get-one-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

	conv, err := d.CreateConversation("pentest", "SYNTH-APR Conversation", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	rule, err := d.CreateInterceptRule("SYNTH-APR Bash Guard", "tool_name", "string", "Bash", "ask", "rule ask", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	id, err := d.CreateInterceptPending(rule.ID, conv.ID, scope, "worker", "Bash", []byte(`{"command":"echo SYNTH-APR-9007"}`), "rule ask", &InterceptAudit{
		RunID: "run-9007", ToolUseID: "call-9007", Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started",
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := d.GetInterceptPending(id)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatalf("GetInterceptPending(%d) returned nil", id)
	}
	if got.ID != id || got.ToolName != "Bash" || got.Status != "pending" || got.DecisionSource != "rule" {
		t.Fatalf("unexpected pending base fields: %+v", got)
	}
	if got.RuleName != "SYNTH-APR Bash Guard" || got.ConvTitle != "SYNTH-APR Conversation" || got.ConvAgentKey != "pentest" {
		t.Fatalf("unexpected enriched fields: rule_name=%q conv_title=%q conv_agent_key=%q", got.RuleName, got.ConvTitle, got.ConvAgentKey)
	}

	if ok, err := d.ResolveInterceptAudit(id, "denied", "deny", "工作已取消", ResolutionCanceled, "", ""); err != nil || !ok {
		t.Fatalf("resolve canceled: ok=%v err=%v", ok, err)
	}
	// Delete conversation and revoke rule; snapshot fallbacks should still populate enriched fields.
	if err := d.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteInterceptRule(rule.ID); err != nil {
		t.Fatal(err)
	}
	after, err := d.GetInterceptPending(id)
	if err != nil || after == nil {
		t.Fatalf("GetInterceptPending after delete: row=%v err=%v", after, err)
	}
	if after.Status != "denied" || after.ResolutionType != ResolutionCanceled {
		t.Fatalf("unexpected resolved state: status=%q resolution_type=%q", after.Status, after.ResolutionType)
	}
	if after.RuleName != "SYNTH-APR Bash Guard" || after.ConvTitle != "SYNTH-APR Conversation" || after.ConvAgentKey != "pentest" {
		t.Fatalf("snapshot fallback mismatch: rule_name=%q conv_title=%q conv_agent_key=%q", after.RuleName, after.ConvTitle, after.ConvAgentKey)
	}

	missing, err := d.GetInterceptPending(-999999)
	if err != nil || missing != nil {
		t.Fatalf("missing id: row=%v err=%v want nil, nil", missing, err)
	}
}
