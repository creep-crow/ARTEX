package db

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestValidateModelPricing(t *testing.T) {
	items, err := ValidateModelPricing([]ModelPricing{
		{Model: "  gpt-4o ", InputPerMillion: 2.5, OutputPerMillion: 10, CacheReadPerMillion: 1.25, CacheWritePerMillion: 0},
		{Model: "claude-sonnet-4", InputPerMillion: 3, OutputPerMillion: 15, CacheReadPerMillion: 0.3, CacheWritePerMillion: 3.75},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 2 || items[0].Model != "claude-sonnet-4" || items[1].Model != "gpt-4o" {
		t.Fatalf("unexpected normalized order/trimming: %+v", items)
	}

	if _, err := ValidateModelPricing([]ModelPricing{{Model: "   "}}); err == nil {
		t.Fatal("expected error for blank model name")
	}
	if _, err := ValidateModelPricing([]ModelPricing{
		{Model: "gpt-4o", InputPerMillion: 1},
		{Model: "GPT-4O", InputPerMillion: 2},
	}); err == nil {
		t.Fatal("expected error for duplicate model names")
	}
	if _, err := ValidateModelPricing([]ModelPricing{{Model: "gpt-4o", CacheWritePerMillion: -0.1}}); err == nil {
		t.Fatal("expected error for negative rate")
	}
	if _, err := ValidateModelPricing([]ModelPricing{{Model: "gpt-4o", OutputPerMillion: math.NaN()}}); err == nil {
		t.Fatal("expected error for NaN rate")
	}
}

func TestModelPricingRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	before, hadBefore, err := d.GetSetting(settingModelPricing)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadBefore {
			_, _ = d.SetSetting(settingModelPricing, before), error(nil)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingModelPricing)
		}
	})

	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, settingModelPricing); err != nil {
		t.Fatal(err)
	}
	if got := d.ModelPricing(); len(got) != 0 {
		t.Fatalf("unset pricing=%+v, want empty slice", got)
	}

	want := []ModelPricing{
		{Model: "claude-sonnet-4", InputPerMillion: 3.0, OutputPerMillion: 15.0, CacheReadPerMillion: 0.3, CacheWritePerMillion: 3.75},
		{Model: "local-qwen", InputPerMillion: 0, OutputPerMillion: 0, CacheReadPerMillion: 0, CacheWritePerMillion: 0},
	}
	saved, err := d.SetModelPricing(want)
	if err != nil {
		t.Fatalf("SetModelPricing: %v", err)
	}
	got := d.ModelPricing()
	if len(got) != len(want) || len(saved) != len(want) {
		t.Fatalf("saved=%+v got=%+v, want %+v", saved, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("item %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestUsageDailyReconcilesCacheWriteAndByModel(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}

	profileName := "test-cache-write-profile"
	taskID := "test-cache-write-task"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profileName)
	})
	if _, err := d.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profileName); err != nil {
		t.Fatal(err)
	}

	rows := []*LLMUsage{
		{
			TaskID:       taskID,
			Worker:       "planner",
			Model:        "claude-sonnet-4",
			ProfileName:  profileName,
			InputTokens:  1000,
			OutputTokens: 200,
			CacheRead:    600,
			CacheWrite:   150,
			Status:       "ok",
		},
		{
			TaskID:       taskID,
			Worker:       "worker",
			Model:        "claude-sonnet-4",
			ProfileName:  profileName,
			InputTokens:  500,
			OutputTokens: 100,
			CacheRead:    300,
			CacheWrite:   75,
			Status:       "ok",
		},
	}
	for _, u := range rows {
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}

	byProfile, err := d.UsageByProfile()
	if err != nil {
		t.Fatalf("UsageByProfile: %v", err)
	}
	var prof *ProfileUsage
	for i := range byProfile {
		if byProfile[i].ProfileName == profileName {
			prof = &byProfile[i]
			break
		}
	}
	if prof == nil {
		t.Fatalf("profile %q not found in UsageByProfile", profileName)
	}

	daily, err := d.UsageDaily(30)
	if err != nil {
		t.Fatalf("UsageDaily: %v", err)
	}
	var sumInput, sumOutput, sumCacheRead, sumCacheWrite int
	for _, bucket := range daily {
		if bucket.ProfileName != profileName {
			continue
		}
		sumInput += bucket.InputTokens
		sumOutput += bucket.OutputTokens
		sumCacheRead += bucket.CacheReadTokens
		sumCacheWrite += bucket.CacheWriteTokens
	}
	if sumInput != prof.InputTokens || sumOutput != prof.OutputTokens || sumCacheRead != prof.CacheReadTokens || sumCacheWrite != prof.CacheWriteTokens {
		t.Fatalf("daily totals (%d,%d,%d,%d) do not reconcile with UsageByProfile (%d,%d,%d,%d)",
			sumInput, sumOutput, sumCacheRead, sumCacheWrite,
			prof.InputTokens, prof.OutputTokens, prof.CacheReadTokens, prof.CacheWriteTokens)
	}
	if sumCacheWrite != 225 {
		t.Fatalf("daily cache_write_tokens=%d, want 225", sumCacheWrite)
	}

	byModel, err := d.UsageByProfileModel()
	if err != nil {
		t.Fatalf("UsageByProfileModel: %v", err)
	}
	foundModel := false
	for _, m := range byModel {
		if m.ProfileName == profileName && m.Model == "claude-sonnet-4" {
			foundModel = true
			if m.InputTokens != 1500 || m.OutputTokens != 300 || m.CacheReadTokens != 900 || m.CacheWriteTokens != 225 || m.Calls != 2 || m.Tasks != 1 {
				t.Fatalf("unexpected ProfileModelUsage: %+v", m)
			}
		}
	}
	if !foundModel {
		t.Fatalf("expected ProfileModelUsage for (%q, claude-sonnet-4)", profileName)
	}
}

func TestArchivedDailyLegacyWithoutCacheWriteUnmarshalsCleanly(t *testing.T) {
	today := time.Now().UTC().Format("2006-01-02")
	raw := `{"token_daily":[{"profile_name":"legacy","date":"` + today + `","input_tokens":100,"output_tokens":20,"cache_read_tokens":40}]}`
	var agg taskArchiveAggregate
	if err := json.Unmarshal([]byte(raw), &agg); err != nil {
		t.Fatalf("unmarshal legacy archive aggregate: %v", err)
	}
	if len(agg.TokenDaily) != 1 {
		t.Fatalf("len(TokenDaily)=%d, want 1", len(agg.TokenDaily))
	}
	if agg.TokenDaily[0].CacheWriteTokens != 0 {
		t.Fatalf("legacy CacheWriteTokens=%d, want 0", agg.TokenDaily[0].CacheWriteTokens)
	}
	if len(agg.TokenModels) != 0 {
		t.Fatalf("legacy TokenModels=%+v, want empty", agg.TokenModels)
	}
}
