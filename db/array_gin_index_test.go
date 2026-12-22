package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func seedMultiTaskBenchmarkAssets(tb testing.TB, d *DB, taskCount, assetsPerTask int) (targetTaskID int64, sourceTaskID int64, targetTech string, cleanup func()) {
	tb.Helper()
	stamp := time.Now().UnixNano()
	targetTech = fmt.Sprintf("gin-bench-tech-%d", stamp)

	sourceTask, err := d.CreateTask(fmt.Sprintf("gin-bench-source-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		tb.Fatal(err)
	}
	targetTask, err := d.CreateTaskWithOptions(fmt.Sprintf("gin-bench-target-%d", stamp), "goal", TaskCreateOptions{
		SourceTaskIDs: []int64{sourceTask.ID},
	})
	if err != nil {
		_ = d.DeleteTask(sourceTask.ID)
		tb.Fatal(err)
	}

	prefix := fmt.Sprintf("ginbench-%d", stamp)
	tx, err := d.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Bulk-insert multi-task assets using generate_series so seeding thousands of rows is fast.
	baseFakeTask := int64(900000000) + (stamp % 1000000)
	totalRows := taskCount * assetsPerTask
	if _, err := tx.Exec(`
INSERT INTO assets(
    type, task_ids, domain, root_domain, url, service_type, port, technologies, last_seen
)
SELECT
    'service',
    CASE
      WHEN g <= $4 THEN ARRAY[$2]::bigint[]
      WHEN g <= $4 * 2 THEN ARRAY[$3]::bigint[]
      ELSE ARRAY[$5 + ((g - 1) / $4)]::bigint[]
    END,
    $1 || '-' || g || '.example.test',
    $1 || '.example.test',
    'https://' || $1 || '-' || g || '.example.test',
    'http',
    443,
    CASE
      WHEN g <= $4 THEN ARRAY[$6, 'nginx']::text[]
      ELSE ARRAY['tech-' || (g % 200), 'nginx']::text[]
    END,
    now() - (g || ' seconds')::interval
FROM generate_series(1, $7) AS g`,
		prefix, targetTask.ID, sourceTask.ID, assetsPerTask, baseFakeTask, targetTech, totalRows); err != nil {
		tb.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
	if _, err := d.Exec(`ANALYZE assets`); err != nil {
		tb.Fatal(err)
	}

	cleanup = func() {
		if _, err := d.Exec(`DELETE FROM assets WHERE root_domain = $1`, prefix+".example.test"); err != nil {
			tb.Errorf("cleanup benchmark assets: %v", err)
		}
		if err := d.DeleteTask(targetTask.ID); err != nil {
			tb.Errorf("cleanup benchmark target task %d: %v", targetTask.ID, err)
		}
		if err := d.DeleteTask(sourceTask.ID); err != nil {
			tb.Errorf("cleanup benchmark source task %d: %v", sourceTask.ID, err)
		}
		if _, err := d.Exec(`ANALYZE assets`); err != nil {
			tb.Errorf("analyze assets after cleanup: %v", err)
		}
	}
	return targetTask.ID, sourceTask.ID, targetTech, cleanup
}

func explainPlan(tb testing.TB, d *DB, query string, args ...any) string {
	tb.Helper()
	rows, err := d.Query("EXPLAIN (FORMAT TEXT) "+query, args...)
	if err != nil {
		tb.Fatalf("EXPLAIN failed for %q: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			tb.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func assertExplainUsesIndex(tb testing.TB, d *DB, label, indexName, query string, args ...any) {
	tb.Helper()
	plan := explainPlan(tb, d, query, args...)
	want := "Bitmap Index Scan on " + indexName
	if !strings.Contains(plan, want) {
		tb.Fatalf("%s: expected EXPLAIN plan to contain %q, got:\n%s", label, want, plan)
	}
}

func readIndexScanCount(tb testing.TB, d *DB, indexName string) int64 {
	tb.Helper()
	if _, err := d.Exec(`SELECT pg_stat_force_next_flush()`); err != nil {
		tb.Fatalf("pg_stat_force_next_flush: %v", err)
	}
	if _, err := d.Exec(`SELECT pg_stat_clear_snapshot()`); err != nil {
		tb.Fatalf("pg_stat_clear_snapshot: %v", err)
	}
	var scans int64
	if err := d.QueryRow(`SELECT COALESCE(idx_scan, 0) FROM pg_stat_user_indexes WHERE indexrelname = $1`, indexName).Scan(&scans); err != nil {
		tb.Fatalf("read idx_scan for %s: %v", indexName, err)
	}
	return scans
}

func assertMethodScansIndex(tb testing.TB, d *DB, label, indexName string, fn func()) {
	tb.Helper()
	before := readIndexScanCount(tb, d, indexName)
	fn()
	after := readIndexScanCount(tb, d, indexName)
	if after <= before {
		tb.Fatalf("%s: expected %s idx_scan to increase (before=%d, after=%d); query may have reverted to Seq Scan", label, indexName, before, after)
	}
}

func TestArrayMembershipResultParity(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})

	stamp := time.Now().UnixNano()
	prefix := fmt.Sprintf("ginparity-%d", stamp)

	sourceTask, err := d.CreateTask(fmt.Sprintf("gin-parity-source-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(sourceTask.ID); err != nil {
			t.Errorf("cleanup source task %d: %v", sourceTask.ID, err)
		}
	})

	targetTask, err := d.CreateTaskWithOptions(fmt.Sprintf("gin-parity-target-%d", stamp), "goal", TaskCreateOptions{
		SourceTaskIDs: []int64{sourceTask.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(targetTask.ID); err != nil {
			t.Errorf("cleanup target task %d: %v", targetTask.ID, err)
		}
	})

	otherTask, err := d.CreateTask(fmt.Sprintf("gin-parity-other-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(otherTask.ID); err != nil {
			t.Errorf("cleanup other task %d: %v", otherTask.ID, err)
		}
	})

	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM assets WHERE root_domain = $1`, prefix+".example.test"); err != nil {
			t.Errorf("cleanup parity assets: %v", err)
		}
	})

	techTarget := fmt.Sprintf("parity-tech-%d", stamp)
	techOther := fmt.Sprintf("other-tech-%d", stamp)

	var exclusiveSvcID, sharedSvcID, subID, sourceSvcID int64
	if err := d.QueryRow(`
INSERT INTO assets(type, task_ids, domain, root_domain, url, service_type, port, technologies, last_seen)
VALUES ('service', ARRAY[$1]::bigint[], $2, $3, $4, 'http', 443, ARRAY[$5, 'nginx']::text[], now() - interval '1 minute')
RETURNING id`,
		targetTask.ID, "excl."+prefix+".example.test", prefix+".example.test", "https://excl."+prefix+".example.test", techTarget).Scan(&exclusiveSvcID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
INSERT INTO assets(type, task_ids, domain, root_domain, url, service_type, port, technologies, last_seen)
VALUES ('service', ARRAY[$1, $2]::bigint[], $3, $4, $5, 'http', 443, ARRAY[$6]::text[], now())
RETURNING id`,
		targetTask.ID, otherTask.ID, "shared."+prefix+".example.test", prefix+".example.test", "https://shared."+prefix+".example.test", techOther).Scan(&sharedSvcID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
INSERT INTO assets(type, task_ids, domain, root_domain, last_seen)
VALUES ('subdomain', ARRAY[$1]::bigint[], $2, $3, now() - interval '2 minutes')
RETURNING id`,
		targetTask.ID, "sub."+prefix+".example.test", prefix+".example.test").Scan(&subID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
INSERT INTO assets(type, task_ids, domain, root_domain, url, service_type, port, technologies, last_seen)
VALUES ('service', ARRAY[$1]::bigint[], $2, $3, $4, 'http', 443, ARRAY[$5]::text[], now() - interval '3 minutes')
RETURNING id`,
		sourceTask.ID, "src."+prefix+".example.test", prefix+".example.test", "https://src."+prefix+".example.test", techTarget).Scan(&sourceSvcID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO assets(type, task_ids, domain, root_domain, url, service_type, port, technologies)
VALUES ('service', ARRAY[$1]::bigint[], $2, $3, $4, 'http', 443, ARRAY[$5]::text[])`,
		otherTask.ID, "other."+prefix+".example.test", prefix+".example.test", "https://other."+prefix+".example.test", techOther); err != nil {
		t.Fatal(err)
	}

	store := d.Assets()

	// QueryByTask, CountByTask, CountsByTypeForTask
	gotAssets, err := store.QueryByTask(targetTask.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAssets) != 3 {
		t.Fatalf("QueryByTask len=%d, want 3", len(gotAssets))
	}
	if gotAssets[0].ID != sharedSvcID || gotAssets[1].ID != exclusiveSvcID || gotAssets[2].ID != subID {
		t.Fatalf("QueryByTask order=%v, want [%d %d %d]", []int64{gotAssets[0].ID, gotAssets[1].ID, gotAssets[2].ID}, sharedSvcID, exclusiveSvcID, subID)
	}

	pagedAssets, err := store.QueryByTask(targetTask.ID, "service", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(pagedAssets) != 1 || pagedAssets[0].ID != exclusiveSvcID {
		t.Fatalf("QueryByTask paged=%+v, want [%d]", pagedAssets, exclusiveSvcID)
	}

	totalCount, err := store.CountByTask(targetTask.ID, "")
	if err != nil || totalCount != 3 {
		t.Fatalf("CountByTask all=%d err=%v, want 3", totalCount, err)
	}
	svcCount, err := store.CountByTask(targetTask.ID, "service")
	if err != nil || svcCount != 2 {
		t.Fatalf("CountByTask service=%d err=%v, want 2", svcCount, err)
	}
	typeCounts, err := store.CountsByTypeForTask(targetTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if typeCounts["service"] != 2 || typeCounts["subdomain"] != 1 || len(typeCounts) != 2 {
		t.Fatalf("CountsByTypeForTask=%v, want service:2 subdomain:1", typeCounts)
	}

	// QueryDSL & CountDSL: task_id==, technology==, taskID scoping
	dslByTaskID := fmt.Sprintf("task_id==%d", targetTask.ID)
	dslCount, err := store.CountDSL(dslByTaskID, "", 0)
	if err != nil || dslCount != 3 {
		t.Fatalf("CountDSL(%q)=%d err=%v, want 3", dslByTaskID, dslCount, err)
	}
	dslRows, err := store.QueryDSL(dslByTaskID, "service", 0, 10, 0)
	if err != nil || len(dslRows) != 2 {
		t.Fatalf("QueryDSL(%q, service) len=%d err=%v, want 2", dslByTaskID, len(dslRows), err)
	}

	dslByTech := fmt.Sprintf(`technology=="%s"`, techTarget)
	techCountAll, err := store.CountDSL(dslByTech, "service", 0)
	if err != nil || techCountAll != 2 {
		t.Fatalf("CountDSL(%q) all=%d err=%v, want 2", dslByTech, techCountAll, err)
	}
	techCountScoped, err := store.CountDSL(dslByTech, "service", targetTask.ID)
	if err != nil || techCountScoped != 1 {
		t.Fatalf("CountDSL(%q, task=%d)=%d err=%v, want 1", dslByTech, targetTask.ID, techCountScoped, err)
	}
	techRowsScoped, err := store.QueryDSL(dslByTech, "service", targetTask.ID, 10, 0)
	if err != nil || len(techRowsScoped) != 1 || techRowsScoped[0].ID != exclusiveSvcID {
		t.Fatalf("QueryDSL(%q, task=%d)=%+v err=%v, want [%d]", dslByTech, targetTask.ID, techRowsScoped, err, exclusiveSvcID)
	}

	// HostsByTask and HostsByTaskWithSources
	taskHosts, err := store.HostsByTask(targetTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantTaskHosts := []string{
		"excl." + prefix + ".example.test",
		"shared." + prefix + ".example.test",
		"sub." + prefix + ".example.test",
	}
	if !slices.Equal(taskHosts, wantTaskHosts) {
		t.Fatalf("HostsByTask=%v, want %v", taskHosts, wantTaskHosts)
	}

	ctxHosts, err := store.HostsByTaskWithSources(targetTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantCtxHosts := []string{
		"excl." + prefix + ".example.test",
		"shared." + prefix + ".example.test",
		"src." + prefix + ".example.test",
		"sub." + prefix + ".example.test",
	}
	if !slices.Equal(ctxHosts, wantCtxHosts) {
		t.Fatalf("HostsByTaskWithSources=%v, want %v", ctxHosts, wantCtxHosts)
	}

	// Empty/non-existent task in HostsByTaskWithSources must return empty slice, not error.
	emptyHosts, err := store.HostsByTaskWithSources(-999999)
	if err != nil || len(emptyHosts) != 0 {
		t.Fatalf("HostsByTaskWithSources(missing)=%v err=%v, want empty", emptyHosts, err)
	}

	// DeleteByTaskID: deletes exclusive assets and detaches shared assets.
	deleted, err := store.DeleteByTaskID(targetTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 2 {
		t.Fatalf("DeleteByTaskID deleted=%d, want 2", deleted)
	}
	remainingForTarget, err := store.CountByTask(targetTask.ID, "")
	if err != nil || remainingForTarget != 0 {
		t.Fatalf("CountByTask after DeleteByTaskID=%d err=%v, want 0", remainingForTarget, err)
	}
	var sharedStillForOther int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id = $1 AND task_ids @> ARRAY[$2]::bigint[]`, sharedSvcID, otherTask.ID).Scan(&sharedStillForOther); err != nil {
		t.Fatal(err)
	}
	if sharedStillForOther != 1 {
		t.Fatalf("shared asset %d should remain attached to otherTask %d", sharedSvcID, otherTask.ID)
	}
	_ = sourceSvcID
}

func TestArrayMembershipQueriesUseGINIndexes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})

	// Seed 5,000 rows across 100 tasks (50 assets/task) so PostgreSQL selects Bitmap Index Scan.
	targetTaskID, sourceTaskID, targetTech, cleanupAssets := seedMultiTaskBenchmarkAssets(t, d, 100, 50)
	t.Cleanup(cleanupAssets)

	// Seed task_archives rows so PostgreSQL selects idx_task_archives_sources.
	stamp := time.Now().UnixNano()
	depTask, err := d.CreateTask(fmt.Sprintf("gin-archive-dep-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(depTask.ID); err != nil {
			t.Errorf("cleanup dep task %d: %v", depTask.ID, err)
		}
	})

	var sourceArchiveID, depArchiveID int64
	if err := d.QueryRow(`
INSERT INTO task_archives(task_id, state, task_name, source_task_ids)
VALUES ($1, 'ready', $2, '{}'::bigint[])
RETURNING id`, sourceTaskID, fmt.Sprintf("gin-arch-src-%d", stamp)).Scan(&sourceArchiveID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_archives WHERE id = $1`, sourceArchiveID); err != nil {
			t.Errorf("cleanup source archive %d: %v", sourceArchiveID, err)
		}
	})
	if err := d.QueryRow(`
INSERT INTO task_archives(task_id, state, task_name, source_task_ids)
VALUES ($1, 'ready', $2, ARRAY[$3]::bigint[])
RETURNING id`, depTask.ID, fmt.Sprintf("gin-arch-dep-%d", stamp), sourceTaskID).Scan(&depArchiveID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_archives WHERE id = $1`, depArchiveID); err != nil {
			t.Errorf("cleanup dep archive %d: %v", depArchiveID, err)
		}
	})

	bulkPrefix := fmt.Sprintf("gin-bulk-arch-%d", stamp)
	bulkExpDesc := fmt.Sprintf("gin-arch-exp-%d", stamp)
	bulkArchiveCount := 1200
	baseArchiveTaskID := int64(800000000) + (stamp % 1000000)
	if _, err := d.Exec(`
WITH ins_exp AS (
  INSERT INTO explorations(description, goal, status)
  SELECT $4, 'goal', 'open'
  FROM generate_series(1, $1)
  RETURNING id
),
numbered_exp AS (
  SELECT id, row_number() OVER () AS rn FROM ins_exp
),
ins_tasks AS (
  INSERT INTO tasks(exploration_id, name, description, goal, archived_at, deleted_at)
  SELECT id, $2 || '-' || rn, '', 'goal', now(), now()
  FROM numbered_exp
  RETURNING id
)
INSERT INTO task_archives(task_id, state, task_name, source_task_ids)
SELECT id, 'ready', $2 || '-arch', ARRAY[$3 + (id % 500)]::bigint[]
FROM ins_tasks`, bulkArchiveCount, bulkPrefix, baseArchiveTaskID, bulkExpDesc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_archives WHERE task_name = $1`, bulkPrefix+"-arch"); err != nil {
			t.Errorf("cleanup bulk task_archives: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM tasks WHERE name LIKE $1`, bulkPrefix+"-%"); err != nil {
			t.Errorf("cleanup bulk tasks: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM explorations WHERE description = $1`, bulkExpDesc); err != nil {
			t.Errorf("cleanup bulk explorations: %v", err)
		}
		if _, err := d.Exec(`ANALYZE task_archives`); err != nil {
			t.Errorf("analyze task_archives after cleanup: %v", err)
		}
	})
	if _, err := d.Exec(`ANALYZE task_archives`); err != nil {
		t.Fatal(err)
	}

	// 1. Verify EXPLAIN plans directly use Bitmap Index Scan on each GIN index.
	dslTaskNode, err := ParseDSL(fmt.Sprintf("task_id==%d", targetTaskID))
	if err != nil {
		t.Fatal(err)
	}
	dslTaskWhere, dslTaskArgs, err := buildDSLWhere(dslTaskNode)
	if err != nil {
		t.Fatal(err)
	}
	assertExplainUsesIndex(t, d, "DSL task_id==", "idx_av2_task_ids",
		"SELECT count(*) FROM assets WHERE "+dslTaskWhere, dslTaskArgs...)

	dslTechNode, err := ParseDSL(fmt.Sprintf(`technology=="%s"`, targetTech))
	if err != nil {
		t.Fatal(err)
	}
	dslTechWhere, dslTechArgs, err := buildDSLWhere(dslTechNode)
	if err != nil {
		t.Fatal(err)
	}
	assertExplainUsesIndex(t, d, "DSL technology== with type='service'", "idx_av2_technologies",
		"SELECT count(*) FROM assets WHERE "+dslTechWhere+" AND type = 'service'", dslTechArgs...)

	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id = $1`, targetTaskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	assertExplainUsesIndex(t, d, "archiveAssetIDsQuery", "idx_av2_task_ids",
		archiveAssetIDsQuery(), targetTaskID, expID)

	assertExplainUsesIndex(t, d, "HostsByTaskWithSources overlap", "idx_av2_task_ids",
		`WITH `+directTaskContextCTE+`,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE a.task_ids && (SELECT COALESCE(array_agg(task_id), '{}'::bigint[]) FROM context_tasks)
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id`, targetTaskID)

	assertExplainUsesIndex(t, d, "RequestTaskArchiveDelete source_task_ids", "idx_task_archives_sources",
		`SELECT task_id FROM task_archives WHERE id<>$1 AND source_task_ids @> ARRAY[$2]::bigint[] AND state NOT IN ('delete_queued','deleting') LIMIT 1`,
		sourceArchiveID, sourceTaskID)

	assertExplainUsesIndex(t, d, "CommitTaskArchiveDelete source_task_ids", "idx_task_archives_sources",
		`SELECT task_id FROM task_archives WHERE id<>$1 AND source_task_ids @> ARRAY[$2]::bigint[] LIMIT 1`,
		sourceArchiveID, sourceTaskID)

	// 2. Verify live production Go methods actually increment GIN index scans at runtime
	// so reverting any method back to = ANY(...) causes an immediate test failure.
	store := d.Assets()

	assertMethodScansIndex(t, d, "QueryByTask", "idx_av2_task_ids", func() {
		rows, err := store.QueryByTask(targetTaskID, "", 20, 0)
		if err != nil || len(rows) != 20 {
			t.Fatalf("QueryByTask len=%d err=%v", len(rows), err)
		}
	})
	assertMethodScansIndex(t, d, "CountByTask", "idx_av2_task_ids", func() {
		n, err := store.CountByTask(targetTaskID, "")
		if err != nil || n != 50 {
			t.Fatalf("CountByTask n=%d err=%v", n, err)
		}
	})
	assertMethodScansIndex(t, d, "CountsByTypeForTask", "idx_av2_task_ids", func() {
		counts, err := store.CountsByTypeForTask(targetTaskID)
		if err != nil || counts["service"] != 50 {
			t.Fatalf("CountsByTypeForTask counts=%v err=%v", counts, err)
		}
	})
	assertMethodScansIndex(t, d, "HostsByTask", "idx_av2_task_ids", func() {
		hosts, err := store.HostsByTask(targetTaskID)
		if err != nil || len(hosts) != 50 {
			t.Fatalf("HostsByTask len=%d err=%v", len(hosts), err)
		}
	})
	assertMethodScansIndex(t, d, "HostsByTaskWithSources", "idx_av2_task_ids", func() {
		hosts, err := store.HostsByTaskWithSources(targetTaskID)
		if err != nil || len(hosts) != 100 {
			t.Fatalf("HostsByTaskWithSources len=%d err=%v", len(hosts), err)
		}
	})
	assertMethodScansIndex(t, d, "CountDSL(taskID)", "idx_av2_task_ids", func() {
		n, err := store.CountDSL("", "", targetTaskID)
		if err != nil || n != 50 {
			t.Fatalf("CountDSL n=%d err=%v", n, err)
		}
	})
	assertMethodScansIndex(t, d, "QueryDSL(taskID)", "idx_av2_task_ids", func() {
		rows, err := store.QueryDSL("", "", targetTaskID, 20, 0)
		if err != nil || len(rows) != 20 {
			t.Fatalf("QueryDSL len=%d err=%v", len(rows), err)
		}
	})
	assertMethodScansIndex(t, d, "CountDSL(technology==, service)", "idx_av2_technologies", func() {
		n, err := store.CountDSL(fmt.Sprintf(`technology=="%s"`, targetTech), "service", 0)
		if err != nil || n != 50 {
			t.Fatalf("CountDSL(tech) n=%d err=%v", n, err)
		}
	})
	assertMethodScansIndex(t, d, "QueryDSL(technology==, service)", "idx_av2_technologies", func() {
		rows, err := store.QueryDSL(fmt.Sprintf(`technology=="%s"`, targetTech), "service", 0, 20, 0)
		if err != nil || len(rows) != 20 {
			t.Fatalf("QueryDSL(tech) len=%d err=%v", len(rows), err)
		}
	})
	assertMethodScansIndex(t, d, "QueueTaskArchiveDeleteAudited", "idx_task_archives_sources", func() {
		_, err := d.QueueTaskArchiveDeleteAudited(context.Background(), sourceArchiveID, GovernanceAuditInput{})
		if !errors.Is(err, ErrTaskArchiveDeleteBlocked) {
			t.Fatalf("QueueTaskArchiveDeleteAudited err=%v, want ErrTaskArchiveDeleteBlocked", err)
		}
	})
}

func BenchmarkTaskAssetGINQueries(b *testing.B) {
	d, err := Open(testDSN(b))
	if err != nil {
		b.Skipf("postgres unavailable (%v) - skipping", err)
	}
	b.Cleanup(func() {
		if err := d.Close(); err != nil {
			b.Errorf("close db: %v", err)
		}
	})

	targetTaskID, _, targetTech, cleanup := seedMultiTaskBenchmarkAssets(b, d, 200, 100)
	b.Cleanup(cleanup)

	store := d.Assets()
	dslExpr := fmt.Sprintf(`technology=="%s"`, targetTech)

	b.Run("QueryByTask", func(b *testing.B) {
		for b.Loop() {
			rows, err := store.QueryByTask(targetTaskID, "", 50, 0)
			if err != nil || len(rows) != 50 {
				b.Fatalf("QueryByTask len=%d err=%v", len(rows), err)
			}
		}
	})
	b.Run("CountByTask", func(b *testing.B) {
		for b.Loop() {
			n, err := store.CountByTask(targetTaskID, "")
			if err != nil || n != 100 {
				b.Fatalf("CountByTask n=%d err=%v", n, err)
			}
		}
	})
	b.Run("CountsByTypeForTask", func(b *testing.B) {
		for b.Loop() {
			counts, err := store.CountsByTypeForTask(targetTaskID)
			if err != nil || counts["service"] != 100 {
				b.Fatalf("CountsByTypeForTask counts=%v err=%v", counts, err)
			}
		}
	})
	b.Run("QueryDSL", func(b *testing.B) {
		for b.Loop() {
			rows, err := store.QueryDSL(dslExpr, "service", targetTaskID, 50, 0)
			if err != nil || len(rows) != 50 {
				b.Fatalf("QueryDSL len=%d err=%v", len(rows), err)
			}
		}
	})
	b.Run("CountDSL", func(b *testing.B) {
		for b.Loop() {
			n, err := store.CountDSL(dslExpr, "service", targetTaskID)
			if err != nil || n != 100 {
				b.Fatalf("CountDSL n=%d err=%v", n, err)
			}
		}
	})
	b.Run("HostsByTaskWithSources", func(b *testing.B) {
		for b.Loop() {
			hosts, err := store.HostsByTaskWithSources(targetTaskID)
			if err != nil || len(hosts) != 200 {
				b.Fatalf("HostsByTaskWithSources len=%d err=%v", len(hosts), err)
			}
		}
	})
}
