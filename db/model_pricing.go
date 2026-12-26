package db

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

const settingModelPricing = "llm_model_pricing"

// ModelPricing stores operator-configured USD rates per 1 million tokens for a
// specific model identifier. Rates are never hardcoded as authoritative billing
// facts; models absent from this table are treated as "Unpriced" in the UI.
type ModelPricing struct {
	Model                string  `json:"model"`
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million"`
	CacheWritePerMillion float64 `json:"cache_write_per_million"`
}

// ValidateModelPricing validates and normalizes a model pricing list.
// Model names are trimmed and must be unique (case-insensitive) and non-empty.
// Rates must be finite and non-negative.
func ValidateModelPricing(items []ModelPricing) ([]ModelPricing, error) {
	if len(items) == 0 {
		return []ModelPricing{}, nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]ModelPricing, 0, len(items))
	for _, item := range items {
		model := strings.TrimSpace(item.Model)
		if model == "" {
			return nil, fmt.Errorf("model name is required")
		}
		key := strings.ToLower(model)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate pricing entry for model %q", model)
		}
		for _, rate := range []struct {
			name string
			val  float64
		}{
			{"input_per_million", item.InputPerMillion},
			{"output_per_million", item.OutputPerMillion},
			{"cache_read_per_million", item.CacheReadPerMillion},
			{"cache_write_per_million", item.CacheWritePerMillion},
		} {
			if math.IsNaN(rate.val) || math.IsInf(rate.val, 0) || rate.val < 0 {
				return nil, fmt.Errorf("invalid %s for model %q: must be a non-negative finite number", rate.name, model)
			}
		}
		seen[key] = struct{}{}
		out = append(out, ModelPricing{
			Model:                model,
			InputPerMillion:      item.InputPerMillion,
			OutputPerMillion:     item.OutputPerMillion,
			CacheReadPerMillion:  item.CacheReadPerMillion,
			CacheWritePerMillion: item.CacheWritePerMillion,
		})
	}
	slices.SortFunc(out, func(a, b ModelPricing) int {
		return cmp.Compare(strings.ToLower(a.Model), strings.ToLower(b.Model))
	})
	return out, nil
}

// ModelPricing reads the operator-configured per-model pricing table from
// settings. Returns an empty slice when unset or unparseable.
func (d *DB) ModelPricing() []ModelPricing {
	if d == nil {
		return []ModelPricing{}
	}
	raw, ok, err := d.GetSetting(settingModelPricing)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return []ModelPricing{}
	}
	var items []ModelPricing
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return []ModelPricing{}
	}
	normalized, err := ValidateModelPricing(items)
	if err != nil {
		return []ModelPricing{}
	}
	return normalized
}

// SetModelPricing validates and persists the operator-configured per-model
// pricing table in settings.
func (d *DB) SetModelPricing(items []ModelPricing) ([]ModelPricing, error) {
	normalized, err := ValidateModelPricing(items)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	if err := d.SetSetting(settingModelPricing, string(raw)); err != nil {
		return nil, err
	}
	return normalized, nil
}
