package db

import (
	"context"
	"fmt"
	"time"
)

// DefaultRetentionBatchSize is the maximum number of expired rows deleted per
// statement during retention pruning so cleanup does not lock active tables.
const DefaultRetentionBatchSize = 1000

// MaxRetentionDays is the maximum allowed TTL window (100 years). It stays well
// below the int64 time.Duration overflow threshold (106,752 days = ~292 years),
// preventing cutoff calculations from wrapping into the future.
const MaxRetentionDays = 36500

// ValidateRetentionDays checks that a retention TTL in days is within [0, MaxRetentionDays].
// Zero disables pruning for that table.
func ValidateRetentionDays(days int) error {
	if days < 0 || days > MaxRetentionDays {
		return fmt.Errorf("retention days %d out of range [0, %d]", days, MaxRetentionDays)
	}
	return nil
}

// RetentionPolicy configures TTL windows (in days) for audit and log tables.
// A zero value disables pruning for that table.
//
// ApprovalArchivalEligibilityDays (PQ-2) is optional, default-disabled (0)
// archival-eligibility metadata for intercept_pending. It never triggers
// automatic DELETE pruning on intercept_pending or append-only governance
// audit tables (governance_audit_events, governance_audit_logs).
type RetentionPolicy struct {
	LLMRecordsTTLDays               int
	LLMUsageTTLDays                 int
	ServerLogsTTLDays               int
	ApprovalArchivalEligibilityDays int
	BatchSize                       int
}

// Validate checks that all configured retention windows are within [0, MaxRetentionDays].
func (p RetentionPolicy) Validate() error {
	if err := ValidateRetentionDays(p.LLMRecordsTTLDays); err != nil {
		return fmt.Errorf("llm_records_retention_days: %w", err)
	}
	if err := ValidateRetentionDays(p.LLMUsageTTLDays); err != nil {
		return fmt.Errorf("llm_usage_retention_days: %w", err)
	}
	if err := ValidateRetentionDays(p.ServerLogsTTLDays); err != nil {
		return fmt.Errorf("server_logs_retention_days: %w", err)
	}
	if err := ValidateRetentionDays(p.ApprovalArchivalEligibilityDays); err != nil {
		return fmt.Errorf("approval_archival_eligibility_days: %w", err)
	}
	return nil
}

// Enabled reports whether at least one prunable table has a positive retention window.
// ApprovalArchivalEligibilityDays is archival metadata only and does not enable pruning.
func (p RetentionPolicy) Enabled() bool {
	return p.LLMRecordsTTLDays > 0 || p.LLMUsageTTLDays > 0 || p.ServerLogsTTLDays > 0
}

// ApprovalDecisionRevocationPolicy describes the active PQ-4 policy gate posture.
type ApprovalDecisionRevocationPolicy struct {
	PolicyID    string `json:"policy_id"`
	Mode        string `json:"mode"`
	Enabled     bool   `json:"enabled"`
	PolicyGated bool   `json:"policy_gated"`
	Summary     string `json:"summary"`
}

// AuditRetentionPolicy describes the active PQ-2 retention and archival posture.
type AuditRetentionPolicy struct {
	PolicyID                        string `json:"policy_id"`
	PolicyGated                     bool   `json:"policy_gated"`
	ApprovalArchivalEligibilityDays int    `json:"approval_archival_eligibility_days"`
	ApprovalArchivalEnabled         bool   `json:"approval_archival_enabled"`
	ApprovalAutoDeleteEnabled       bool   `json:"approval_auto_delete_enabled"`
	GovernanceAuditAppendOnly       bool   `json:"governance_audit_append_only"`
	LLMRecordsRetentionDays         int    `json:"llm_records_retention_days"`
	LLMUsageRetentionDays           int    `json:"llm_usage_retention_days"`
	ServerLogsRetentionDays         int    `json:"server_logs_retention_days"`
	Summary                         string `json:"summary"`
}

// GovernancePolicyStatus summarizes active PQ-4 and PQ-2 governance policy gates.
type GovernancePolicyStatus struct {
	ApprovalDecisionRevocation ApprovalDecisionRevocationPolicy `json:"approval_decision_revocation"`
	AuditRetention             AuditRetentionPolicy             `json:"audit_retention"`
}

// BuildGovernancePolicyStatus constructs the read-only governance policy posture
// from the active decision revocation mode and retention configuration.
func BuildGovernancePolicyStatus(revocationMode string, retention RetentionPolicy) GovernancePolicyStatus {
	if revocationMode == "" {
		revocationMode = ApprovalDecisionRevocationModeImmutable
	}
	archivalSummary := "Approval records (intercept_pending) have no active TTL deletion or archival window (disabled by default); governance audit tables remain append-only."
	if retention.ApprovalArchivalEligibilityDays > 0 {
		archivalSummary = fmt.Sprintf("Approval records (intercept_pending) are marked eligible for administrator archival after %d days (no automatic DELETE); governance audit tables remain append-only.", retention.ApprovalArchivalEligibilityDays)
	}
	return GovernancePolicyStatus{
		ApprovalDecisionRevocation: ApprovalDecisionRevocationPolicy{
			PolicyID:    "PQ-4",
			Mode:        revocationMode,
			Enabled:     revocationMode != ApprovalDecisionRevocationModeImmutable,
			PolicyGated: true,
			Summary:     "Individual approval decisions remain immutable after resolution by default policy (PQ-4).",
		},
		AuditRetention: AuditRetentionPolicy{
			PolicyID:                        "PQ-2",
			PolicyGated:                     true,
			ApprovalArchivalEligibilityDays: retention.ApprovalArchivalEligibilityDays,
			ApprovalArchivalEnabled:         retention.ApprovalArchivalEligibilityDays > 0,
			ApprovalAutoDeleteEnabled:       false,
			GovernanceAuditAppendOnly:       true,
			LLMRecordsRetentionDays:         retention.LLMRecordsTTLDays,
			LLMUsageRetentionDays:           retention.LLMUsageTTLDays,
			ServerLogsRetentionDays:         retention.ServerLogsTTLDays,
			Summary:                         archivalSummary,
		},
	}
}

func retentionCutoff(now time.Time, days int) (time.Time, error) {
	if days <= 0 || days > MaxRetentionDays {
		return time.Time{}, fmt.Errorf("retention days %d out of range [1, %d]", days, MaxRetentionDays)
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	if !cutoff.Before(now) {
		return time.Time{}, fmt.Errorf("retention cutoff %s is not before %s", cutoff.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	return cutoff, nil
}

// RetentionPruneResult summarizes rows removed in a single pruning cycle.
type RetentionPruneResult struct {
	LLMRecordsDeleted int64 `json:"llm_records_deleted"`
	LLMUsageDeleted   int64 `json:"llm_usage_deleted"`
	ServerLogsDeleted int64 `json:"server_logs_deleted"`
}

// EnsureRetentionIndexes creates timestamp indexes required for bounded-batch
// retention pruning on existing databases.
func (d *DB) EnsureRetentionIndexes() error {
	_, err := d.Exec(`CREATE INDEX IF NOT EXISTS idx_server_logs_created_at ON server_logs(created_at)`)
	return err
}

// PruneLLMRecords deletes llm_records rows older than cutoff in bounded batches.
func (d *DB) PruneLLMRecords(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	return d.pruneByTimestamp(ctx, "llm_records", "ts", cutoff, batchSize)
}

// PruneLLMUsage deletes llm_usage rows older than cutoff in bounded batches.
func (d *DB) PruneLLMUsage(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	return d.pruneByTimestamp(ctx, "llm_usage", "ts", cutoff, batchSize)
}

// PruneServerLogs deletes server_logs rows older than cutoff in bounded batches.
func (d *DB) PruneServerLogs(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	return d.pruneByTimestamp(ctx, "server_logs", "created_at", cutoff, batchSize)
}

// PruneAuditRetention enforces policy against llm_records, llm_usage, and
// server_logs using bounded-batch deletes.
func (d *DB) PruneAuditRetention(ctx context.Context, policy RetentionPolicy, now time.Time) (RetentionPruneResult, error) {
	var res RetentionPruneResult
	if err := policy.Validate(); err != nil {
		return res, fmt.Errorf("invalid retention policy: %w", err)
	}
	if !policy.Enabled() {
		return res, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	batchSize := policy.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultRetentionBatchSize
	}
	if policy.LLMRecordsTTLDays > 0 {
		cutoff, err := retentionCutoff(now, policy.LLMRecordsTTLDays)
		if err != nil {
			return res, fmt.Errorf("prune llm_records: %w", err)
		}
		n, err := d.PruneLLMRecords(ctx, cutoff, batchSize)
		res.LLMRecordsDeleted = n
		if err != nil {
			return res, fmt.Errorf("prune llm_records: %w", err)
		}
	}
	if policy.LLMUsageTTLDays > 0 {
		cutoff, err := retentionCutoff(now, policy.LLMUsageTTLDays)
		if err != nil {
			return res, fmt.Errorf("prune llm_usage: %w", err)
		}
		n, err := d.PruneLLMUsage(ctx, cutoff, batchSize)
		res.LLMUsageDeleted = n
		if err != nil {
			return res, fmt.Errorf("prune llm_usage: %w", err)
		}
	}
	if policy.ServerLogsTTLDays > 0 {
		cutoff, err := retentionCutoff(now, policy.ServerLogsTTLDays)
		if err != nil {
			return res, fmt.Errorf("prune server_logs: %w", err)
		}
		n, err := d.PruneServerLogs(ctx, cutoff, batchSize)
		res.ServerLogsDeleted = n
		if err != nil {
			return res, fmt.Errorf("prune server_logs: %w", err)
		}
	}
	return res, nil
}

func (d *DB) pruneByTimestamp(ctx context.Context, table, tsCol string, cutoff time.Time, batchSize int) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if batchSize <= 0 {
		batchSize = DefaultRetentionBatchSize
	}
	// table and tsCol are internal constants from callers above.
	query := fmt.Sprintf(`DELETE FROM %s WHERE id IN (
		SELECT id FROM %s WHERE %s < $1 ORDER BY %s ASC, id ASC LIMIT $2
	)`, table, table, tsCol, tsCol)

	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := d.ExecContext(ctx, query, cutoff, batchSize)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < int64(batchSize) {
			return total, nil
		}
	}
}
