package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLLMPricingAndUsageStatsAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	beforePricing := m.pg.ModelPricing()
	t.Cleanup(func() {
		_, _ = m.pg.SetModelPricing(beforePricing)
	})

	do := func(method, path string, body any) (int, []byte) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	// Reject negative pricing
	code, _ := do("PUT", "/api/llm/pricing", map[string]any{
		"pricing": []db.ModelPricing{{Model: "bad-model", InputPerMillion: -1}},
	})
	if code != 400 {
		t.Fatalf("PUT invalid pricing status=%d, want 400", code)
	}

	// Save valid pricing and read back
	want := []db.ModelPricing{
		{Model: "claude-sonnet-4", InputPerMillion: 3, OutputPerMillion: 15, CacheReadPerMillion: 0.3, CacheWritePerMillion: 3.75},
	}
	code, raw := do("PUT", "/api/llm/pricing", map[string]any{"pricing": want})
	if code != 200 {
		t.Fatalf("PUT pricing status=%d body=%s", code, string(raw))
	}
	code, raw = do("GET", "/api/llm/pricing", nil)
	if code != 200 {
		t.Fatalf("GET pricing status=%d body=%s", code, string(raw))
	}
	var pricingResp struct {
		Pricing []db.ModelPricing `json:"pricing"`
	}
	if err := json.Unmarshal(raw, &pricingResp); err != nil {
		t.Fatalf("unmarshal pricing: %v", err)
	}
	if len(pricingResp.Pricing) != 1 || pricingResp.Pricing[0] != want[0] {
		t.Fatalf("GET pricing=%+v, want %+v", pricingResp.Pricing, want)
	}

	// Insert usage row and verify GET /api/tokens/usage includes cache_write_tokens in daily and by_model
	profName := "api-test-profile-pricing"
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profName)
	})
	if err := m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:       "api-test-task",
		Worker:       "worker",
		Model:        "claude-sonnet-4",
		ProfileName:  profName,
		InputTokens:  2000,
		OutputTokens: 400,
		CacheRead:    1200,
		CacheWrite:   300,
		Status:       "ok",
	}); err != nil {
		t.Fatalf("InsertLLMUsage: %v", err)
	}

	code, raw = do("GET", "/api/tokens/usage?days=30", nil)
	if code != 200 {
		t.Fatalf("GET /api/tokens/usage status=%d body=%s", code, string(raw))
	}
	var usageResp struct {
		ByProfile []db.ProfileUsage      `json:"by_profile"`
		Daily     []db.ProfileDayUsage   `json:"daily"`
		ByModel   []db.ProfileModelUsage `json:"by_model"`
	}
	if err := json.Unmarshal(raw, &usageResp); err != nil {
		t.Fatalf("unmarshal usage: %v", err)
	}
	foundDaily := false
	for _, d := range usageResp.Daily {
		if d.ProfileName == profName {
			foundDaily = true
			if d.CacheWriteTokens != 300 || d.InputTokens != 2000 || d.CacheReadTokens != 1200 || d.OutputTokens != 400 {
				t.Fatalf("unexpected daily bucket: %+v", d)
			}
		}
	}
	if !foundDaily {
		t.Fatalf("expected daily bucket for %q", profName)
	}
	foundModel := false
	for _, bm := range usageResp.ByModel {
		if bm.ProfileName == profName && bm.Model == "claude-sonnet-4" {
			foundModel = true
			if bm.CacheWriteTokens != 300 {
				t.Fatalf("unexpected by_model row: %+v", bm)
			}
		}
	}
	if !foundModel {
		t.Fatalf("expected by_model row for %q", profName)
	}
}
