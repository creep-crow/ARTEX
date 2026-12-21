package db

import (
	"context"
	"fmt"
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
}
