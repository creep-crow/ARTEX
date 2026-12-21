package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCommandsActivityJoinScopedToExploration(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	t1, err := d.CreateTask(fmt.Sprintf("cmd-join-1-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(t1.ID); err != nil {
			t.Errorf("cleanup DeleteTask(%d): %v", t1.ID, err)
		}
	})

	t2, err := d.CreateTask(fmt.Sprintf("cmd-join-2-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(t2.ID); err != nil {
			t.Errorf("cleanup DeleteTask(%d): %v", t2.ID, err)
		}
	})

	sharedToolUseID := fmt.Sprintf("call_shared_%d", stamp)
	if _, err := d.Exec(`
INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, is_error, detail) VALUES
  ($1, 'worker', 'tool_use', 'Bash', $3, false, 'echo exp1'),
  ($1, 'worker', 'tool_result', 'Bash', $3, false, 'out-exp1'),
  ($2, 'worker', 'tool_use', 'Bash', $3, false, 'echo exp2'),
  ($2, 'worker', 'tool_result', 'Bash', $3, true, 'err-exp2')`,
		t1.ExplorationID, t2.ExplorationID, sharedToolUseID); err != nil {
		t.Fatal(err)
	}

	exp1 := t1.ExplorationID
	cmds1, total1, err := d.ListCommands(&exp1, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total1 != 1 || len(cmds1) != 1 {
		t.Fatalf("exp1 ListCommands total=%d len=%d, want 1", total1, len(cmds1))
	}
	if cmds1[0].Output != "out-exp1" || cmds1[0].IsError {
		t.Fatalf("exp1 command paired wrong result: %+v", cmds1[0])
	}

	stats1, err := d.ToolStats(&exp1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats1) != 1 || stats1[0].Tool != "Bash" || stats1[0].Total != 1 || stats1[0].Errors != 0 {
		t.Fatalf("exp1 ToolStats=%+v, want Bash total=1 errors=0", stats1)
	}

	exp2 := t2.ExplorationID
	stats2, err := d.ToolStats(&exp2, "exp2")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats2) != 1 || stats2[0].Tool != "Bash" || stats2[0].Total != 1 || stats2[0].Errors != 1 {
		t.Fatalf("exp2 ToolStats=%+v, want Bash total=1 errors=1", stats2)
	}
}

func TestTokenByModelAndLLMRecordsTaskFilters(t *testing.T) {
	dsn := testDSN(t)
	outer, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = outer.Close() })
	if err := outer.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	stamp := time.Now().UnixNano()
	outerModel := fmt.Sprintf("model-outer-unrelated-%d", stamp)
	var outerRecordID int64
	if err := outer.QueryRow(
		`INSERT INTO llm_records(model, session_id, task_id, status) VALUES ($1, 's-outer', NULL, 'ok') RETURNING id`,
		outerModel,
	).Scan(&outerRecordID); err != nil {
		t.Fatalf("seed outer llm_records row: %v", err)
	}
	t.Cleanup(func() {
		if _, err := outer.Exec(`DELETE FROM llm_records WHERE id = $1`, outerRecordID); err != nil {
			t.Errorf("cleanup outer llm_records row %d: %v", outerRecordID, err)
		}
	})

	d, _ := openIsolatedSchemaDB(t, outer, dsn, "test_llm_task_filters")
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskA := fmt.Sprintf("task-filter-a-%d", stamp)
	taskB := fmt.Sprintf("task-filter-b-%d", stamp)
	modelEmpty := fmt.Sprintf("model-empty-%d", stamp)
	modelA1 := fmt.Sprintf("model-a1-%d", stamp)
	modelA2 := fmt.Sprintf("model-a2-%d", stamp)

	// Insert usage for taskA, taskB, and empty task_id (normalized to NULL on write).
	for _, u := range []*LLMUsage{
		{TaskID: taskA, Model: modelA1, InputTokens: 100, OutputTokens: 50, CacheRead: 10, CacheWrite: 5, Status: "ok"},
		{TaskID: taskA, Model: modelA1, InputTokens: 20, OutputTokens: 30, CacheRead: 2, CacheWrite: 1, Status: "ok"},
		{TaskID: taskA, Model: modelA2, InputTokens: 10, OutputTokens: 5, Status: "ok"},
		{TaskID: taskB, Model: modelA1, InputTokens: 999, OutputTokens: 999, Status: "ok"},
		{TaskID: "", Model: modelEmpty, InputTokens: 42, OutputTokens: 8, Status: "ok"},
	} {
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatal(err)
		}
	}

	// Also insert a legacy empty-string task_id row and verify startup migration normalizes it.
	if _, err := d.Exec(`INSERT INTO llm_usage(task_id, model, input_tokens, output_tokens, status) VALUES ('', $1, 8, 2, 'ok')`, modelEmpty); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	modelsA, err := d.TokenByModel(taskA)
	if err != nil {
		t.Fatal(err)
	}
	if len(modelsA) != 2 {
		t.Fatalf("TokenByModel(taskA) len=%d, want 2: %+v", len(modelsA), modelsA)
	}
	if modelsA[0].Model != modelA1 || modelsA[0].Calls != 2 || modelsA[0].InputTokens != 120 || modelsA[0].OutputTokens != 80 ||
		modelsA[0].CacheReadTokens != 12 || modelsA[0].CacheWriteTokens != 6 {
		t.Fatalf("unexpected modelsA[0]: %+v", modelsA[0])
	}
	if modelsA[1].Model != modelA2 || modelsA[1].Calls != 1 || modelsA[1].InputTokens != 10 || modelsA[1].OutputTokens != 5 {
		t.Fatalf("unexpected modelsA[1]: %+v", modelsA[1])
	}

	modelsEmpty, err := d.TokenByModel("")
	if err != nil {
		t.Fatal(err)
	}
	if len(modelsEmpty) != 1 || modelsEmpty[0].Model != modelEmpty || modelsEmpty[0].Calls != 2 ||
		modelsEmpty[0].InputTokens != 50 || modelsEmpty[0].OutputTokens != 10 {
		t.Fatalf("TokenByModel(\"\")=%+v, want single %s calls=2 in=50 out=10", modelsEmpty, modelEmpty)
	}

	// Insert llm_records for taskA (2), taskB (1), and empty task_id (1 via InsertLLMRecord + 1 legacy '').
	for _, r := range []*LLMRecord{
		{Model: modelA1, SessionID: "s1", TaskID: taskA, Status: "ok"},
		{Model: modelA2, SessionID: "s1", TaskID: taskA, Status: "ok"},
		{Model: modelA1, SessionID: "s2", TaskID: taskB, Status: "ok"},
		{Model: modelEmpty, SessionID: "s0", TaskID: "", Status: "ok"},
	} {
		if err := d.InsertLLMRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO llm_records(model, session_id, task_id, status) VALUES ($1, 's0-legacy', '', 'ok')`, modelEmpty); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	recsA, totalA, err := d.ListLLMRecords("", "", taskA, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if totalA != 2 || len(recsA) != 2 {
		t.Fatalf("ListLLMRecords(taskA) total=%d len=%d, want 2", totalA, len(recsA))
	}
	if recsA[0].ID <= recsA[1].ID {
		t.Fatalf("ListLLMRecords not ordered by id DESC: %d <= %d", recsA[0].ID, recsA[1].ID)
	}

	tasks, err := d.LLMTasks()
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 3 ||
		tasks[0].TaskID != UnassignedLLMTaskID || tasks[0].Count != 2 ||
		tasks[1].TaskID != taskB || tasks[1].Count != 1 ||
		tasks[2].TaskID != taskA || tasks[2].Count != 2 {
		t.Fatalf("LLMTasks=%+v, want [unassigned(2), taskB(1), taskA(2)]", tasks)
	}

	recsUnassigned, totalUnassigned, err := d.ListLLMRecords("", "", UnassignedLLMTaskID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if totalUnassigned != 2 || len(recsUnassigned) != 2 {
		t.Fatalf("ListLLMRecords(unassigned) total=%d len=%d, want 2", totalUnassigned, len(recsUnassigned))
	}

	deletedA, err := d.DeleteLLMRecords(taskA)
	if err != nil {
		t.Fatal(err)
	}
	if deletedA != 2 {
		t.Fatalf("DeleteLLMRecords(taskA)=%d, want 2", deletedA)
	}
	recsAfter, totalAfter, err := d.ListLLMRecords("", "", taskA, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if totalAfter != 0 || len(recsAfter) != 0 {
		t.Fatalf("expected 0 records for taskA after delete, got total=%d", totalAfter)
	}

	// Verify DeleteLLMRecords("") deletes exactly the two NULL rows in the isolated
	// schema without affecting taskB or the unrelated NULL row in the outer schema.
	deletedEmpty, err := d.DeleteLLMRecords("")
	if err != nil {
		t.Fatal(err)
	}
	if deletedEmpty != 2 {
		t.Fatalf("DeleteLLMRecords(\"\")=%d, want 2", deletedEmpty)
	}
	var remainingNull int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE task_id IS NULL`).Scan(&remainingNull); err != nil {
		t.Fatal(err)
	}
	if remainingNull != 0 {
		t.Fatalf("expected 0 NULL task_id records after DeleteLLMRecords(\"\"), got %d", remainingNull)
	}
	_, totalB, err := d.ListLLMRecords("", "", taskB, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if totalB != 1 {
		t.Fatalf("expected taskB record intact after DeleteLLMRecords(\"\"), got total=%d", totalB)
	}

	var outerStillExists int
	if err := outer.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE id = $1`, outerRecordID).Scan(&outerStillExists); err != nil {
		t.Fatalf("check outer llm_records row %d: %v", outerRecordID, err)
	}
	if outerStillExists != 1 {
		t.Fatalf("outer unrelated llm_records row %d count=%d, want 1", outerRecordID, outerStillExists)
	}
}

func TestQueryPlansUseIndexes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck

	// Force the planner to prefer index plans over seq scans on small test tables
	// so we verify every query is sargable and can use its target index.
	if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}

	explain := func(query string, args ...any) string {
		t.Helper()
		rows, err := tx.Query("EXPLAIN "+query, args...)
		if err != nil {
			t.Fatalf("EXPLAIN failed for %s: %v", query, err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}

	cases := []struct {
		name        string
		query       string
		args        []any
		wantIndexes []string
	}{
		{
			name: "ToolStats",
			query: `SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*) AS total,
				COUNT(*) FILTER (WHERE COALESCE(r.is_error,false)) AS errors
				FROM activity u
				LEFT JOIN activity r ON r.exploration_id = u.exploration_id AND r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
				WHERE u.kind = 'tool_use' AND u.exploration_id = $1
				GROUP BY 1 ORDER BY total DESC, tool ASC`,
			args:        []any{int64(1)},
			wantIndexes: []string{"idx_act_tool_call"},
		},
		{
			name: "ListCommands",
			query: `SELECT u.id, u.exploration_id, COALESCE(u.worker,''), COALESCE(u.tool,''), COALESCE(u.detail,''),
				COALESCE(r.detail,''), COALESCE(r.is_error, false), u.created_at
				FROM activity u
				LEFT JOIN activity r ON r.exploration_id = u.exploration_id AND r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
				WHERE u.kind = 'tool_use' AND u.exploration_id = $1
				ORDER BY u.id DESC LIMIT 50 OFFSET 0`,
			args:        []any{int64(1)},
			wantIndexes: []string{"idx_act_tool_call"},
		},
		{
			name: "TokenByModel non-empty",
			query: `SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
				COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
				COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
				FROM llm_usage WHERE task_id = $1
				GROUP BY model ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`,
			args:        []any{"42"},
			wantIndexes: []string{"idx_llm_usage_model", "idx_llm_usage_task"},
		},
		{
			name: "TokenByModel empty",
			query: `SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
				COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
				COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
				FROM llm_usage WHERE task_id IS NULL
				GROUP BY model ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`,
			wantIndexes: []string{"idx_llm_usage_model", "idx_llm_usage_task"},
		},
		{
			name: "ListLLMRecords",
			query: `SELECT id, ts, COALESCE(model,'') FROM llm_records
				WHERE true AND task_id = $1 ORDER BY id DESC LIMIT 50 OFFSET 0`,
			args:        []any{"42"},
			wantIndexes: []string{"idx_llm_records_task_id"},
		},
		{
			name:        "LLMTasks",
			query:       `SELECT task_id, COUNT(*) AS n FROM llm_records WHERE task_id IS NOT NULL GROUP BY task_id ORDER BY MAX(id) DESC`,
			wantIndexes: []string{"idx_llm_records_task_id"},
		},
		{
			name:        "DeleteLLMRecords non-empty",
			query:       `DELETE FROM llm_records WHERE task_id = $1`,
			args:        []any{"42"},
			wantIndexes: []string{"idx_llm_records_task_id"},
		},
		{
			name:        "DeleteLLMRecords empty",
			query:       `DELETE FROM llm_records WHERE task_id IS NULL`,
			wantIndexes: []string{"idx_llm_records_task_id"},
		},
		{
			name:        "ArchiveSnapshotLLMRecords",
			query:       `SELECT * FROM llm_records WHERE task_id = $1 ORDER BY id`,
			args:        []any{"42"},
			wantIndexes: []string{"idx_llm_records_task_id"},
		},
		{
			name:        "ArchiveSnapshotLLMUsage",
			query:       `SELECT * FROM llm_usage WHERE task_id = $1 OR exploration_id = $2 ORDER BY id`,
			args:        []any{"42", int64(7)},
			wantIndexes: []string{"idx_llm_usage_task", "idx_llm_usage_model"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := explain(tc.query, tc.args...)
			matched := false
			for _, idx := range tc.wantIndexes {
				if strings.Contains(plan, idx) {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("expected plan to use one of %v, got:\n%s", tc.wantIndexes, plan)
			}
		})
	}
}
