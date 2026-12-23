package db

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"
)

func TestPruneAuditRetentionBoundedBatches(t *testing.T) {
	dsn := testDSN(t)
	outer, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = outer.Close() })

	d, _ := openIsolatedSchemaDB(t, outer, dsn, "test_audit_retention")
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TABLE IF NOT EXISTS server_logs (
		id BIGSERIAL PRIMARY KEY,
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		level TEXT NOT NULL DEFAULT 'info',
		tag TEXT NOT NULL DEFAULT '',
		text TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureRetentionIndexes(); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	oldTS := now.Add(-10 * 24 * time.Hour)
	freshTS := now.Add(-2 * 24 * time.Hour)

	// Seed 5 expired and 2 fresh rows in each table so batchSize=2 forces multiple batches.
	for i := range 5 {
		if _, err := d.Exec(`INSERT INTO llm_records(ts, model, session_id, status) VALUES ($1, 'm', $2, 'ok')`, oldTS.Add(time.Duration(i)*time.Second), fmt.Sprintf("old-%d", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, model, input_tokens, output_tokens, status) VALUES ($1, 'm', 1, 1, 'ok')`, oldTS.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO server_logs(created_at, level, tag, text) VALUES ($1, 'info', 'test', $2)`, oldTS.Add(time.Duration(i)*time.Second), fmt.Sprintf("old-log-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		if _, err := d.Exec(`INSERT INTO llm_records(ts, model, session_id, status) VALUES ($1, 'm', $2, 'ok')`, freshTS.Add(time.Duration(i)*time.Second), fmt.Sprintf("fresh-%d", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, model, input_tokens, output_tokens, status) VALUES ($1, 'm', 1, 1, 'ok')`, freshTS.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO server_logs(created_at, level, tag, text) VALUES ($1, 'info', 'test', $2)`, freshTS.Add(time.Duration(i)*time.Second), fmt.Sprintf("fresh-log-%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	// Disabled policy must delete nothing.
	noop, err := d.PruneAuditRetention(context.Background(), RetentionPolicy{}, now)
	if err != nil {
		t.Fatalf("disabled prune: %v", err)
	}
	if noop.LLMRecordsDeleted != 0 || noop.LLMUsageDeleted != 0 || noop.ServerLogsDeleted != 0 {
		t.Fatalf("disabled policy deleted rows: %+v", noop)
	}

	res, err := d.PruneAuditRetention(context.Background(), RetentionPolicy{
		LLMRecordsTTLDays: 7,
		LLMUsageTTLDays:   7,
		ServerLogsTTLDays: 7,
		BatchSize:         2,
	}, now)
	if err != nil {
		t.Fatalf("PruneAuditRetention: %v", err)
	}
	if res.LLMRecordsDeleted != 5 || res.LLMUsageDeleted != 5 || res.ServerLogsDeleted != 5 {
		t.Fatalf("unexpected prune result: %+v, want 5/5/5", res)
	}

	for _, table := range []string{"llm_records", "llm_usage", "server_logs"} {
		var remaining int
		if err := d.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 2 {
			t.Errorf("%s remaining=%d, want 2 fresh rows", table, remaining)
		}
	}

	// Boundary check: MaxRetentionDays is valid and must not delete current rows.
	maxRes, err := d.PruneAuditRetention(context.Background(), RetentionPolicy{
		LLMRecordsTTLDays: MaxRetentionDays,
		LLMUsageTTLDays:   MaxRetentionDays,
		ServerLogsTTLDays: MaxRetentionDays,
		BatchSize:         2,
	}, now)
	if err != nil {
		t.Fatalf("PruneAuditRetention at MaxRetentionDays=%d failed: %v", MaxRetentionDays, err)
	}
	if maxRes.LLMRecordsDeleted != 0 || maxRes.LLMUsageDeleted != 0 || maxRes.ServerLogsDeleted != 0 {
		t.Fatalf("MaxRetentionDays unexpectedly deleted fresh rows: %+v", maxRes)
	}

	// Overflow and out-of-range values (including 106752 days which overflows int64 time.Duration)
	// must be rejected before running any DELETE so fresh rows are never deleted.
	invalidPolicies := []RetentionPolicy{
		{LLMRecordsTTLDays: -1},
		{LLMUsageTTLDays: -5},
		{ServerLogsTTLDays: -1},
		{LLMRecordsTTLDays: MaxRetentionDays + 1},
		{LLMUsageTTLDays: MaxRetentionDays + 1},
		{ServerLogsTTLDays: MaxRetentionDays + 1},
		{LLMRecordsTTLDays: 106752},
		{LLMUsageTTLDays: 106752},
		{ServerLogsTTLDays: 106752},
		{LLMRecordsTTLDays: math.MaxInt},
		// Valid table mixed with an invalid table must halt the entire cycle.
		{LLMRecordsTTLDays: 1, ServerLogsTTLDays: 106752},
	}
	for _, pol := range invalidPolicies {
		res, err := d.PruneAuditRetention(context.Background(), pol, now)
		if err == nil {
			t.Fatalf("PruneAuditRetention(%+v) succeeded, want validation error", pol)
		}
		if res.LLMRecordsDeleted != 0 || res.LLMUsageDeleted != 0 || res.ServerLogsDeleted != 0 {
			t.Fatalf("invalid policy %+v deleted rows: %+v", pol, res)
		}
	}
	for _, table := range []string{"llm_records", "llm_usage", "server_logs"} {
		var remaining int
		if err := d.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 2 {
			t.Errorf("%s remaining=%d after invalid policies, want 2 fresh rows", table, remaining)
		}
	}
}

func TestValidateRetentionDaysBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, valid := range []int{0, 1, 7, 365, MaxRetentionDays} {
		if err := ValidateRetentionDays(valid); err != nil {
			t.Errorf("ValidateRetentionDays(%d) = %v, want nil", valid, err)
		}
		if valid > 0 {
			cutoff, err := retentionCutoff(now, valid)
			if err != nil {
				t.Errorf("retentionCutoff(%d) = %v, want nil", valid, err)
			}
			if !cutoff.Before(now) {
				t.Errorf("retentionCutoff(%d) = %s is not before %s", valid, cutoff, now)
			}
		}
	}
	for _, invalid := range []int{-1, -100, MaxRetentionDays + 1, 106752, math.MaxInt} {
		if err := ValidateRetentionDays(invalid); err == nil {
			t.Errorf("ValidateRetentionDays(%d) = nil, want error", invalid)
		}
		if _, err := retentionCutoff(now, invalid); err == nil {
			t.Errorf("retentionCutoff(%d) = nil, want error", invalid)
		}
	}
}

func TestRetentionPolicyPQ2ArchivalEligibilityAndStatus(t *testing.T) {
	// Default policy disables automatic pruning and approval archival eligibility.
	def := RetentionPolicy{}
	if err := def.Validate(); err != nil {
		t.Fatalf("default RetentionPolicy.Validate() = %v", err)
	}
	if def.Enabled() {
		t.Fatal("default RetentionPolicy.Enabled() = true, want false")
	}

	// Setting ApprovalArchivalEligibilityDays alone is metadata-only (must not enable pruning).
	archivalOnly := RetentionPolicy{ApprovalArchivalEligibilityDays: 90}
	if err := archivalOnly.Validate(); err != nil {
		t.Fatalf("archival-only Validate() = %v", err)
	}
	if archivalOnly.Enabled() {
		t.Fatal("archival-only Enabled() = true, want false (no automatic DELETE on intercept_pending)")
	}

	// Out-of-range ApprovalArchivalEligibilityDays must fail validation.
	for _, bad := range []int{-1, MaxRetentionDays + 1} {
		if err := (RetentionPolicy{ApprovalArchivalEligibilityDays: bad}).Validate(); err == nil {
			t.Errorf("Validate(ApprovalArchivalEligibilityDays=%d) = nil, want error", bad)
		}
	}

	// Default GovernancePolicyStatus clearly surfaces PQ-4 and PQ-2 as policy-gated and disabled.
	status := BuildGovernancePolicyStatus("", def)
	if status.ApprovalDecisionRevocation.PolicyID != "PQ-4" ||
		status.ApprovalDecisionRevocation.Mode != ApprovalDecisionRevocationModeImmutable ||
		status.ApprovalDecisionRevocation.Enabled ||
		!status.ApprovalDecisionRevocation.PolicyGated {
		t.Fatalf("unexpected PQ-4 policy status: %+v", status.ApprovalDecisionRevocation)
	}
	if status.AuditRetention.PolicyID != "PQ-2" ||
		!status.AuditRetention.PolicyGated ||
		status.AuditRetention.ApprovalArchivalEligibilityDays != 0 ||
		status.AuditRetention.ApprovalArchivalEnabled ||
		status.AuditRetention.ApprovalAutoDeleteEnabled ||
		!status.AuditRetention.GovernanceAuditAppendOnly {
		t.Fatalf("unexpected PQ-2 policy status: %+v", status.AuditRetention)
	}
}
