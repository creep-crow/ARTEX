package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/redact"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": int64(1), "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": int64(2), "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Body != payload || rows[1].ID != 2 || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	values := [][]byte{
		json.RawMessage(`{"id":1,"body":"first"}`),
		json.RawMessage(`{"id":2,"body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for wantID := int64(1); wantID <= 2; wantID++ {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%d, want %d", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	for _, version := range []int{TaskArchiveLegacyFormatVersion, TaskArchiveFormatVersion} {
		if !IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be supported", version)
		}
	}
	for _, version := range []int{0, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: TaskArchiveLegacyFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive(1, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid streamed table metadata returned %v", err)
		}
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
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
	task, err := d.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{Name: "cold task"})
	if err != nil {
		t.Fatal(err)
	}
	var companyID, llmProfileID int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("archive-company-%d", task.ID), fmt.Sprintf("archive-company-%d", task.ID)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','archive-model') RETURNING id`,
		fmt.Sprintf("archive-chain-%d", task.ID)).Scan(&llmProfileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2,llm_profile_id=$3,active_llm_profile_id=$3 WHERE id=$1`, task.ID, companyID, llmProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,0,'quota_exhausted','balance exhausted',$3,$4,$3)`, task.ID, llmProfileID, exhaustedAt, chainCreatedAt); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, fmt.Sprint(task.ID), task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmProfileID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%d", task.ID)
	skillName := fmt.Sprintf("archive-skill-%d", task.ID)
	toolName := fmt.Sprintf("archive-tool-%d", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%d", task.ID)
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath || snapshot.DataCounts["llm_records"] != 1 {
		t.Fatalf("unexpected streamed LLM metadata: paths=%v counts=%v", snapshot.StreamedTables, snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 {
		t.Fatal("streamed LLM records were also retained in manifest memory")
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	var nodes, assets, usage int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("任务企业 %d 已删除", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetID, task.ID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).
		Scan(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	var restoredCompanyID *int64
	var restoredStatus, restoredError string
	var restoredExhaustedAt, restoredCreatedAt time.Time
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, task.ID).Scan(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != nil {
		t.Fatalf("deleted legacy company restored as %v", *restoredCompanyID)
	}
	if err := d.QueryRow(`SELECT status,COALESCE(last_error,''),exhausted_at,created_at FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`,
		task.ID, llmProfileID).Scan(&restoredStatus, &restoredError, &restoredExhaustedAt, &restoredCreatedAt); err != nil {
		t.Fatal(err)
	}
	if restoredStatus != "quota_exhausted" || restoredError != "balance exhausted" ||
		!restoredExhaustedAt.Equal(exhaustedAt) || !restoredCreatedAt.Equal(chainCreatedAt) {
		t.Fatalf("LLM chain state/time mismatch: status=%s error=%q exhausted=%s created=%s",
			restoredStatus, restoredError, restoredExhaustedAt, restoredCreatedAt)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	source, err := d.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, source.ID, dependent.ID)
		_ = d.DeleteTask(dependent.ID)
		_ = d.DeleteTask(source.ID)
	}()

	blockers, err := d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%d, want dependent %d", blockers[source.ID], dependent.ID)
	}
	if err := d.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(dependent.ID); err != nil {
		t.Fatal(err)
	}
	blockers, err = d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != 0 {
		t.Fatalf("queued dependent must not block source, got %d", blocker)
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, d *DB, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}

func TestTaskArchiveExcludesLLMRecordsByDefaultAndRedactsOptIn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("archive redact task", "verify default exclude and opt-in redact", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID))
		_ = d.DeleteTask(task.ID)
	})

	// Insert a pre-existing unredacted row directly to prove archive export scrubs legacy rows too.
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID:       fmt.Sprint(task.ID),
		Model:        "archive-redact-model",
		SessionID:    "archive-redact-session",
		Status:       "ok",
		RequestBody:  `{"prompt":"Authorization: Bearer legacy-secret-99999 SSN 123-45-6789"}`,
		ResponseBody: `{"text":"sk-ant-api03-legacysecret123456"}`,
		RawRequest:   `{"api_key":"raw-legacy-api-key","user":"alice@corp.internal"}`,
		RawResponse:  `data: {"token":"ghp_1234567890abcdefghij123456"}`,
	}); err != nil {
		t.Fatal(err)
	}

	// Default SnapshotTaskArchive excludes llm_records completely.
	defaultSnap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if defaultSnap.DataCounts["llm_records"] != 0 || rawRowCount(defaultSnap.Tables["llm_records"]) != 0 {
		t.Fatalf("default archive should exclude llm_records: count=%d raw=%s", defaultSnap.DataCounts["llm_records"], string(defaultSnap.Tables["llm_records"]))
	}
	if _, ok := defaultSnap.StreamedTables["llm_records"]; ok {
		t.Fatal("default archive must not register streamed llm_records")
	}

	// Explicit opt-in exports redacted NDJSON rows.
	customRedactor, err := redact.New([]string{`\b\d{3}-\d{2}-\d{4}\b`, `[A-Za-z0-9._%+-]+@corp\.internal`})
	if err != nil {
		t.Fatal(err)
	}
	var ndjson bytes.Buffer
	optInSnap, err := d.SnapshotTaskArchiveWithOptions(task.ID, TaskArchiveSnapshotOptions{
		IncludeLLMRecords: true,
		LLMRecordsWriter:  &ndjson,
		Redactor:          customRedactor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if optInSnap.DataCounts["llm_records"] != 1 || optInSnap.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath {
		t.Fatalf("unexpected opt-in metadata: counts=%v streamed=%v", optInSnap.DataCounts, optInSnap.StreamedTables)
	}
	exported := ndjson.String()
	for _, secret := range []string{
		"legacy-secret-99999",
		"123-45-6789",
		"sk-ant-api03-legacysecret123456",
		"raw-legacy-api-key",
		"alice@corp.internal",
		"ghp_1234567890abcdefghij123456",
	} {
		if strings.Contains(exported, secret) {
			t.Errorf("exported llm_records.ndjson leaked secret %q: %s", secret, exported)
		}
	}
	if !strings.Contains(exported, redact.Placeholder) {
		t.Fatalf("exported llm_records.ndjson missing redaction placeholder: %s", exported)
	}

	// Full archive -> restore round-trip under the default policy (llm_records excluded):
	// CompleteTaskArchive must NOT delete online llm_records when they are not captured
	// in the archive snapshot, and RestoreTaskArchive must succeed with online llm_records intact.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	defaultCommitSnap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(queued.ID, defaultCommitSnap, "/tmp/test-default-policy.tar.zst", "sha256-default", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden after default archive, got %+v, %v", live, err)
	}
	var onlineCountAfterArchive int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&onlineCountAfterArchive); err != nil {
		t.Fatal(err)
	}
	if onlineCountAfterArchive != 1 {
		t.Fatalf("default archive deleted unarchived online llm_records: count=%d, want 1", onlineCountAfterArchive)
	}

	if _, err := d.QueueTaskArchiveRestore(queued.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='restore_database',progress=40 WHERE id=$1`, queued.ID, Restoring); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(queued.ID, defaultCommitSnap, 0); err != nil {
		t.Fatalf("RestoreTaskArchive under default policy failed: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(queued.ID); err != nil {
		t.Fatal(err)
	}
	restoredTask, err := d.GetTask(task.ID)
	if err != nil || restoredTask == nil {
		t.Fatalf("restored task missing after default archive restore: task=%+v err=%v", restoredTask, err)
	}
	var onlineCountAfterRestore int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&onlineCountAfterRestore); err != nil {
		t.Fatal(err)
	}
	if onlineCountAfterRestore != 1 {
		t.Fatalf("online llm_records missing after default archive restore: count=%d, want 1", onlineCountAfterRestore)
	}
}

func TestTaskArchiveRestoreWithDeletedInterceptRuleAndConversation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive intercept fk", "restore with deleted rule", TaskCreateOptions{Name: "intercept-archive-task"})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := d.CreateInterceptRule("temp-archive-rule", "tool_input", "string", "echo", "deny", "denied by temp rule", 10, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	conv, err := d.CreateConversation("temp-archive-conv", "main", nil)
	if err != nil {
		t.Fatal(err)
	}
	pendingID, err := d.CreateDecidedIntercept(rule.ID, conv.ID, fmt.Sprint(task.ID), "worker", "bash", []byte(`{"cmd":"echo hi"}`), "denied", "denied by temp rule", &InterceptAudit{
		InitialAction:   "deny",
		RuleName:        rule.Name,
		ExecutionStatus: "not_executed",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	var llmRecords bytes.Buffer
	snap, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(queued.ID, snap, "/tmp/test-intercept-archive.tar.zst", "sha256", 123, 64); err != nil {
		t.Fatal(err)
	}
	// Hard-delete the intercept rule row directly (DeleteInterceptRule now soft-deletes)
	// and delete the conversation while the task is archived to exercise missing-FK restore.
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(queued.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='restore_database',progress=40 WHERE id=$1`, queued.ID, Restoring); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(queued.ID, snap, 0, bytes.NewReader(llmRecords.Bytes()))
	if err != nil {
		t.Fatalf("RestoreTaskArchive failed after deleting rule/conversation: %v", err)
	}
	if len(warnings) < 2 {
		t.Fatalf("expected warnings for deleted rule and conversation, got %v", warnings)
	}
	archiveRow, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(archiveRow.Warnings) < 2 {
		t.Fatalf("expected task_archives.warnings to persist warnings, got %v", archiveRow.Warnings)
	}
	detail, err := d.GetInterceptDetail(pendingID)
	if err != nil {
		t.Fatal(err)
	}
	if detail == nil {
		t.Fatal("restored intercept_pending row missing")
	}
	if detail.RuleID != nil || detail.ConversationID != nil {
		t.Fatalf("expected nil rule_id and conversation_id, got rule_id=%v conv_id=%v", detail.RuleID, detail.ConversationID)
	}
	if detail.Audit == nil || detail.Audit.OriginalRuleID != rule.ID || detail.Audit.OriginalConversationID != conv.ID {
		t.Fatalf("expected original IDs preserved in audit, got %+v", detail.Audit)
	}
}

func TestDeleteConversationPreservesInterceptPendingAudit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	conv, err := d.CreateConversation("audit-retention-conv", "main", nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := d.CreateDecidedIntercept(0, conv.ID, "conv-delete-audit", "agent", "bash", []byte(`{"cmd":"id"}`), "allowed", "ok", &InterceptAudit{
		InitialAction:   "allow",
		ExecutionStatus: "succeeded",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id)
		_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	if err := d.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetInterceptDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("intercept_pending row was cascaded instead of preserved")
	}
	if got.ConversationID != nil {
		t.Fatalf("expected conversation_id=nil after conversation deletion, got %v", *got.ConversationID)
	}
}

func TestTaskArchiveMigrationPreservesUnknownRedactionStatus(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// 1. Exercise the real PostgreSQL schema migration on an isolated pre-upgrade
	// task_archives table that does NOT yet have the `redacted` column.
	schemaName := fmt.Sprintf("test_archive_redaction_mig_%d", time.Now().UnixNano())
	if _, err := d.Exec(`CREATE SCHEMA ` + schemaName); err != nil {
		t.Fatalf("create isolated schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP SCHEMA IF EXISTS ` + schemaName + ` CASCADE`)
	})

	if _, err := d.Exec(`CREATE TABLE ` + schemaName + `.task_archives (
		id                         BIGSERIAL PRIMARY KEY,
		task_id                    BIGINT NOT NULL UNIQUE,
		state                      TEXT NOT NULL DEFAULT 'ready',
		phase                      TEXT NOT NULL DEFAULT 'ready',
		progress                   INTEGER NOT NULL DEFAULT 100,
		error                      TEXT NOT NULL DEFAULT '',
		warnings                   JSONB NOT NULL DEFAULT '[]',
		format_version             INTEGER NOT NULL DEFAULT 2,
		include_llm_records        BOOLEAN NOT NULL DEFAULT false,
		archive_path               TEXT NOT NULL DEFAULT '',
		sha256                     TEXT NOT NULL DEFAULT '',
		original_size              BIGINT NOT NULL DEFAULT 0,
		compressed_size            BIGINT NOT NULL DEFAULT 0,
		task_name                  TEXT NOT NULL DEFAULT '',
		task_description           TEXT NOT NULL DEFAULT '',
		task_goal                  TEXT NOT NULL DEFAULT '',
		original_status            TEXT NOT NULL DEFAULT 'completed',
		category_id_snapshot       BIGINT,
		category_name_snapshot     TEXT NOT NULL DEFAULT '',
		source_task_ids            BIGINT[] NOT NULL DEFAULT '{}',
		remaining_timeout_seconds  BIGINT NOT NULL DEFAULT 0,
		data_counts                JSONB NOT NULL DEFAULT '{}',
		aggregate_stats            JSONB NOT NULL DEFAULT '{}',
		archived_at                TIMESTAMPTZ,
		requested_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
		created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
		updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		t.Fatalf("create pre-upgrade task_archives: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO ` + schemaName + `.task_archives(task_id, state, phase, progress, task_name, archived_at)
		VALUES (90001, 'ready', 'ready', 100, 'legacy-pre-upgrade-archive', now())`); err != nil {
		t.Fatalf("insert pre-upgrade archive row: %v", err)
	}

	// Run the exact migration statements from db/schema.sql.
	for _, stmt := range []string{
		`ALTER TABLE ` + schemaName + `.task_archives ADD COLUMN IF NOT EXISTS redacted BOOLEAN`,
		`ALTER TABLE ` + schemaName + `.task_archives ALTER COLUMN redacted DROP NOT NULL`,
		`ALTER TABLE ` + schemaName + `.task_archives ALTER COLUMN redacted DROP DEFAULT`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			t.Fatalf("migration statement %q failed: %v", stmt, err)
		}
	}

	migrated, err := scanTaskArchive(d.QueryRow(`SELECT ` + taskArchiveCols + ` FROM ` + schemaName + `.task_archives WHERE task_id=90001`))
	if err != nil {
		t.Fatalf("scan migrated pre-upgrade archive: %v", err)
	}
	if migrated.Redacted != nil {
		t.Fatalf("pre-upgrade archive must have redacted=nil (unknown), got %v", *migrated.Redacted)
	}
	if migrated.RedactionStatus != TaskArchiveRedactionUnknown {
		t.Fatalf("pre-upgrade archive redaction_status=%q, want %q", migrated.RedactionStatus, TaskArchiveRedactionUnknown)
	}
	if migrated.IsRedactedConfirmed() {
		t.Fatal("pre-upgrade archive must not report IsRedactedConfirmed()=true")
	}
	migratedJSON, err := json.Marshal(migrated)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migratedJSON), `"redacted":null`) ||
		!strings.Contains(string(migratedJSON), `"redaction_status":"unknown"`) {
		t.Fatalf("pre-upgrade archive JSON should expose unknown redaction state, got: %s", string(migratedJSON))
	}

	// 2. Verify live DB behavior for pre-migration NULL row vs post-migration new archives.
	legacyTask, err := d.CreateTask("synthetic pre-upgrade task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	newDefaultTask, err := d.CreateTask("synthetic post-migration default task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	newOptOutTask, err := d.CreateTask("synthetic post-migration opt-out task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []int64{legacyTask.ID, newDefaultTask.ID, newOptOutTask.ID} {
			_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id)
			_ = d.DeleteTask(id)
		}
	})

	// Simulate an existing pre-upgrade archive row (redacted IS NULL) in live task_archives.
	var legacyArchiveID int64
	if err := d.QueryRow(`INSERT INTO task_archives(task_id, state, phase, progress, task_name, archived_at)
		VALUES ($1, 'ready', 'ready', 100, 'legacy-pre-upgrade', now()) RETURNING id`, legacyTask.ID).Scan(&legacyArchiveID); err != nil {
		t.Fatalf("insert legacy live archive: %v", err)
	}
	gotLegacy, err := d.GetTaskArchive(legacyArchiveID)
	if err != nil {
		t.Fatal(err)
	}
	if gotLegacy == nil || gotLegacy.Redacted != nil || gotLegacy.RedactionStatus != TaskArchiveRedactionUnknown || gotLegacy.IsRedactedConfirmed() {
		t.Fatalf("legacy live archive should remain unknown/unconfirmed, got %+v", gotLegacy)
	}

	// Post-migration default archive must record redacted=true ("redacted").
	if err := d.SetPaused(newDefaultTask.ID, true); err != nil {
		t.Fatal(err)
	}
	defaultArchive, err := d.QueueTaskArchive(newDefaultTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if defaultArchive.Redacted == nil || !*defaultArchive.Redacted || defaultArchive.RedactionStatus != TaskArchiveRedactionRedacted || !defaultArchive.IsRedactedConfirmed() {
		t.Fatalf("post-migration default archive should be confirmed redacted, got %+v", defaultArchive)
	}

	// Post-migration explicit opt-out archive must record redacted=false ("unredacted").
	if err := d.SetPaused(newOptOutTask.ID, true); err != nil {
		t.Fatal(err)
	}
	optOutArchive, err := d.QueueTaskArchiveWithOptionsAudited(context.Background(), newOptOutTask.ID, TaskArchiveQueueOptions{Unredacted: true}, GovernanceAuditInput{})
	if err != nil {
		t.Fatal(err)
	}
	if optOutArchive.Redacted == nil || *optOutArchive.Redacted || optOutArchive.RedactionStatus != TaskArchiveRedactionUnredacted || optOutArchive.IsRedactedConfirmed() {
		t.Fatalf("post-migration opt-out archive should be unredacted, got %+v", optOutArchive)
	}
}
