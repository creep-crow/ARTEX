package db

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The raw-body columns were added after release, so existing installs only get
// them through llmRecordsMigrate. This runs the real migration against the dev
// PG on a table stripped back to its pre-upgrade shape, inside a transaction
// that is always rolled back — PG does transactional DDL, so nothing persists.
func TestLLMRecordsMigrateAddsRawColumnsToOldTable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // the test never commits

	// Roll the table back to how a pre-upgrade install looks.
	if _, err := tx.Exec(`ALTER TABLE llm_records DROP COLUMN IF EXISTS raw_request, DROP COLUMN IF EXISTS raw_response`); err != nil {
		t.Fatalf("simulate old table: %v", err)
	}
	if _, err := tx.Exec(llmRecordsMigrate); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	for _, col := range []string{"raw_request", "raw_response"} {
		var n int
		if err := tx.QueryRow(
			`SELECT count(*) FROM information_schema.columns
			 WHERE table_name='llm_records' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatalf("inspect %s: %v", col, err)
		}
		if n != 1 {
			t.Errorf("column %s missing after migrate", col)
		}
	}

	// Re-running must stay a no-op (the migration runs on every startup).
	if _, err := tx.Exec(llmRecordsMigrate); err != nil {
		t.Fatalf("migrate is not idempotent: %v", err)
	}

	// An insert carrying raw bodies must round-trip through the migrated table.
	var got string
	if err := tx.QueryRow(
		`INSERT INTO llm_records(model, raw_request, raw_response) VALUES ('m','{"a":1}','data: x')
		 RETURNING raw_response`).Scan(&got); err != nil {
		t.Fatalf("insert into migrated table: %v", err)
	}
	if got != "data: x" {
		t.Errorf("raw_response=%q want %q", got, "data: x")
	}
}

func TestLLMRecordsAndUsageMigrateIndexAndEmptyTaskID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure llm_records: %v", err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}

	var idxDef string
	if err := d.QueryRow(`SELECT indexdef FROM pg_indexes WHERE tablename='llm_records' AND indexname='idx_llm_records_task_id'`).Scan(&idxDef); err != nil {
		t.Fatalf("idx_llm_records_task_id missing after EnsureLLMRecordsTable: %v", err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Simulate an upgraded table lacking the new index and carrying a legacy '' task_id row.
	if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_llm_records_task_id`); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	var recID int64
	if err := tx.QueryRow(`INSERT INTO llm_records(model, task_id) VALUES ('legacy-m', '') RETURNING id`).Scan(&recID); err != nil {
		t.Fatalf("insert legacy llm_records row: %v", err)
	}
	if _, err := tx.Exec(llmRecordsMigrate); err != nil {
		t.Fatalf("llmRecordsMigrate: %v", err)
	}
	if err := tx.QueryRow(`SELECT indexdef FROM pg_indexes WHERE tablename='llm_records' AND indexname='idx_llm_records_task_id'`).Scan(&idxDef); err != nil {
		t.Fatalf("idx_llm_records_task_id missing after llmRecordsMigrate: %v", err)
	}
	var isNull bool
	if err := tx.QueryRow(`SELECT task_id IS NULL FROM llm_records WHERE id=$1`, recID).Scan(&isNull); err != nil {
		t.Fatalf("check normalized llm_records task_id: %v", err)
	}
	if !isNull {
		t.Errorf("expected legacy empty llm_records.task_id to be normalized to NULL")
	}

	// Simulate a legacy '' task_id row in llm_usage and run llmUsageMigrate.
	var usageID int64
	if err := tx.QueryRow(`INSERT INTO llm_usage(model, task_id, input_tokens, output_tokens) VALUES ('legacy-m', '', 10, 5) RETURNING id`).Scan(&usageID); err != nil {
		t.Fatalf("insert legacy llm_usage row: %v", err)
	}
	if _, err := tx.Exec(llmUsageMigrate); err != nil {
		t.Fatalf("llmUsageMigrate: %v", err)
	}
	if err := tx.QueryRow(`SELECT task_id IS NULL FROM llm_usage WHERE id=$1`, usageID).Scan(&isNull); err != nil {
		t.Fatalf("check normalized llm_usage task_id: %v", err)
	}
	if !isNull {
		t.Errorf("expected legacy empty llm_usage.task_id to be normalized to NULL")
	}
}

// openIsolatedSchemaDB creates a temporary PostgreSQL schema and returns a
// single-connection *DB pinned to that schema via search_path. Cleanup closes
// the scoped connection first, then drops the temporary schema via outer.
func openIsolatedSchemaDB(t *testing.T, outer *DB, dsn, prefix string) (*DB, string) {
	t.Helper()
	schema := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	if _, err := outer.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("create schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		if _, err := outer.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop schema %s: %v", schema, err)
		}
	})

	rawDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	rawDB.SetMaxOpenConns(1)
	rawDB.SetMaxIdleConns(1)
	rawDB.SetConnMaxLifetime(0)

	scoped := &DB{DB: rawDB}
	if _, err := scoped.Exec(`SET search_path TO ` + schema); err != nil {
		t.Fatalf("set search_path: %v", err)
	}

	var curSchema string
	if err := scoped.QueryRow(`SELECT current_schema()`).Scan(&curSchema); err != nil {
		t.Fatalf("current_schema: %v", err)
	}
	if curSchema != schema {
		t.Fatalf("current_schema=%q, want %q", curSchema, schema)
	}
	return scoped, schema
}

func TestEnsureLLMRecordsTableUpgradesOldTableWithoutTaskID(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	scoped, schema := openIsolatedSchemaDB(t, d, dsn, "test_llm_records_old")

	// Create a pre-upgrade llm_records table that has neither task_id nor idx_llm_records_task_id.
	if _, err := scoped.Exec(`
CREATE TABLE llm_records (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ DEFAULT now(),
    model         TEXT,
    session_id    TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT
);
CREATE INDEX idx_llm_records_ts ON llm_records(ts);
CREATE INDEX idx_llm_records_session ON llm_records(session_id);
`); err != nil {
		t.Fatalf("create old llm_records table: %v", err)
	}
	if _, err := scoped.Exec(`INSERT INTO llm_records(model, session_id, status) VALUES ('old-model', 's-old', 'ok')`); err != nil {
		t.Fatalf("seed old llm_records row: %v", err)
	}

	// Call the full EnsureLLMRecordsTable twice: first to upgrade the old table,
	// second to verify idempotency.
	if err := scoped.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("first EnsureLLMRecordsTable on old table failed: %v", err)
	}
	if err := scoped.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("second EnsureLLMRecordsTable failed: %v", err)
	}

	var colCount int
	if err := scoped.QueryRow(
		`SELECT count(*) FROM information_schema.columns
		 WHERE table_schema=$1 AND table_name='llm_records' AND column_name='task_id'`, schema).Scan(&colCount); err != nil {
		t.Fatalf("inspect task_id column: %v", err)
	}
	if colCount != 1 {
		t.Fatalf("task_id column missing after EnsureLLMRecordsTable (count=%d)", colCount)
	}

	var idxDef string
	if err := scoped.QueryRow(
		`SELECT indexdef FROM pg_indexes
		 WHERE schemaname=$1 AND tablename='llm_records' AND indexname='idx_llm_records_task_id'`, schema).Scan(&idxDef); err != nil {
		t.Fatalf("idx_llm_records_task_id missing after EnsureLLMRecordsTable: %v", err)
	}
	if !strings.Contains(idxDef, "task_id") || !strings.Contains(idxDef, "id DESC") {
		t.Errorf("unexpected idx_llm_records_task_id definition: %s", idxDef)
	}

	// Verify both the preserved pre-upgrade row and a newly inserted task_id row work.
	if err := scoped.InsertLLMRecord(&LLMRecord{Model: "new-model", SessionID: "s-new", TaskID: "task-upgraded", Status: "ok"}); err != nil {
		t.Fatalf("InsertLLMRecord after upgrade: %v", err)
	}
	recs, total, err := scoped.ListLLMRecords("", "", "task-upgraded", 0, 10)
	if err != nil {
		t.Fatalf("ListLLMRecords after upgrade: %v", err)
	}
	if total != 1 || len(recs) != 1 || recs[0].TaskID != "task-upgraded" {
		t.Fatalf("unexpected upgraded records: total=%d recs=%+v", total, recs)
	}
}
