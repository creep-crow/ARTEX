package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestUsageStatsSharesArchivedTaskAggregatesLoad(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	suffix := fmt.Sprintf("usage-stats-%d", time.Now().UnixNano())
	profileName := "prof-" + suffix
	taskID := "task-" + suffix
	today := time.Now().UTC().Format("2006-01-02")

	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID:       taskID,
		Worker:       "worker",
		Model:        "gpt-test",
		ProfileName:  profileName,
		InputTokens:  100,
		OutputTokens: 50,
		CacheRead:    20,
		CacheWrite:   10,
		Status:       "ok",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, taskID)
	}()

	archTask, err := d.CreateTask("arch-"+suffix, "archive usage stats test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	archiveTaskID := archTask.ID
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id = $1`, archiveTaskID)
		_ = d.DeleteTask(archiveTaskID)
	}()
	if _, err := d.Exec(`UPDATE tasks SET archived_at = now() WHERE id = $1`, archiveTaskID); err != nil {
		t.Fatal(err)
	}

	aggRaw, err := json.Marshal(taskArchiveAggregate{
		TokenProfiles: []ProfileUsage{{
			ProfileName:      profileName,
			Calls:            2,
			Tasks:            1,
			InputTokens:      40,
			OutputTokens:     25,
			CacheReadTokens:  5,
			CacheWriteTokens: 3,
		}},
		TokenDaily: []ProfileDayUsage{{
			ProfileName:     profileName,
			Date:            today,
			InputTokens:     40,
			OutputTokens:    25,
			CacheReadTokens: 5,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO task_archives (
	task_id, state, phase, progress, format_version, archive_path,
	task_name, task_description, task_goal, original_status,
	data_counts, aggregate_stats, archived_at
) VALUES ($1, 'ready', 'done', 100, $2, '/tmp/test.tar.zst',
	$3, '', '', 'completed', '{}'::jsonb, $4::jsonb, now())`,
		archiveTaskID, TaskArchiveFormatVersion, "arch-"+suffix, string(aggRaw)); err != nil {
		t.Fatal(err)
	}

	before := ArchivedTaskAggregatesLoadCount()
	byProfile, daily, err := d.UsageStats(365)
	if err != nil {
		t.Fatal(err)
	}
	loads := ArchivedTaskAggregatesLoadCount() - before
	if loads != 1 {
		t.Fatalf("archivedTaskAggregates loads=%d, want 1", loads)
	}

	// Standalone callers must remain compatible and return identical results.
	wantByProfile, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	wantDaily, err := d.UsageDaily(365)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(byProfile, wantByProfile) {
		t.Fatalf("UsageStats byProfile mismatch:\ngot:  %+v\nwant: %+v", byProfile, wantByProfile)
	}
	if !reflect.DeepEqual(daily, wantDaily) {
		t.Fatalf("UsageStats daily mismatch:\ngot:  %+v\nwant: %+v", daily, wantDaily)
	}

	var matchedProfile *ProfileUsage
	for i := range byProfile {
		if byProfile[i].ProfileName == profileName {
			matchedProfile = &byProfile[i]
			break
		}
	}
	if matchedProfile == nil {
		t.Fatalf("profile %q missing from UsageStats", profileName)
	}
	if matchedProfile.Calls != 3 || matchedProfile.Tasks != 2 ||
		matchedProfile.InputTokens != 140 || matchedProfile.OutputTokens != 75 ||
		matchedProfile.CacheReadTokens != 25 || matchedProfile.CacheWriteTokens != 13 {
		t.Fatalf("merged profile=%+v, want calls=3 tasks=2 in=140 out=75 cr=25 cw=13", *matchedProfile)
	}

	var matchedDay *ProfileDayUsage
	for i := range daily {
		if daily[i].ProfileName == profileName && daily[i].Date == today {
			matchedDay = &daily[i]
			break
		}
	}
	if matchedDay == nil {
		t.Fatalf("daily bucket (%q, %q) missing from UsageStats", profileName, today)
	}
	if matchedDay.InputTokens != 140 || matchedDay.OutputTokens != 75 || matchedDay.CacheReadTokens != 25 {
		t.Fatalf("merged daily=%+v, want in=140 out=75 cr=25", *matchedDay)
	}
}
