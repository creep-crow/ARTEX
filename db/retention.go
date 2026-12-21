package db

import (
	"context"
	"fmt"
	"time"
)

// DefaultRetentionBatchSize is the maximum number of expired rows deleted per
// statement during retention pruning so cleanup does not lock active tables.
const DefaultRetentionBatchSize = 1000

// RetentionPolicy configures TTL windows (in days) for audit and log tables.
// A non-positive value disables pruning for that table.
type RetentionPolicy struct {
	LLMRecordsTTLDays int
	LLMUsageTTLDays   int
	ServerLogsTTLDays int
	BatchSize         int
}

// Enabled reports whether at least one table has a positive retention window.
func (p RetentionPolicy) Enabled() bool {
	return p.LLMRecordsTTLDays > 0 || p.LLMUsageTTLDays > 0 || p.ServerLogsTTLDays > 0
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
		cutoff := now.Add(-time.Duration(policy.LLMRecordsTTLDays) * 24 * time.Hour)
		n, err := d.PruneLLMRecords(ctx, cutoff, batchSize)
		res.LLMRecordsDeleted = n
		if err != nil {
			return res, fmt.Errorf("prune llm_records: %w", err)
		}
	}
	if policy.LLMUsageTTLDays > 0 {
		cutoff := now.Add(-time.Duration(policy.LLMUsageTTLDays) * 24 * time.Hour)
		n, err := d.PruneLLMUsage(ctx, cutoff, batchSize)
		res.LLMUsageDeleted = n
		if err != nil {
			return res, fmt.Errorf("prune llm_usage: %w", err)
		}
	}
	if policy.ServerLogsTTLDays > 0 {
		cutoff := now.Add(-time.Duration(policy.ServerLogsTTLDays) * 24 * time.Hour)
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
