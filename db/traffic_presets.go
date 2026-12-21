package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxTrafficPresetNameRunes = 120
	MaxTrafficPresetDescRunes = 500
)

var (
	ErrTrafficFilterPresetInvalid      = errors.New("invalid traffic filter preset")
	ErrTrafficFilterPresetNameConflict = errors.New("traffic filter preset name already exists")
	ErrTrafficFilterPresetNotFound     = errors.New("traffic filter preset not found")
	ErrTrafficFilterPresetBuiltin      = errors.New("built-in traffic filter preset cannot be modified or deleted")
)

// TrafficFilterConfig is the JSONB filter definition persisted inside a
// traffic_filter_presets row. It mirrors the query parameters of GET /api/traffic.
type TrafficFilterConfig struct {
	Host          string   `json:"host,omitempty"`
	Method        string   `json:"method,omitempty"`
	Query         string   `json:"q,omitempty"`
	Body          string   `json:"body,omitempty"`
	Path          string   `json:"path,omitempty"`
	Status        string   `json:"status,omitempty"`
	RespMin       string   `json:"resp_min,omitempty"`
	RespMax       string   `json:"resp_max,omitempty"`
	MimeTypes     []string `json:"mime_types,omitempty"`
	HideStatic    bool     `json:"hide_static,omitempty"`
	InScope       bool     `json:"in_scope,omitempty"`
	ScopeTaskID   *int64   `json:"scope_task_id,omitempty"`
	ExcludeHosts  []string `json:"exclude_hosts,omitempty"`
	ExcludePaths  []string `json:"exclude_paths,omitempty"`
	ExcludeStatus []string `json:"exclude_status,omitempty"`
	ExcludeMimes  []string `json:"exclude_mimes,omitempty"`
}

// TrafficFilterPreset is one saved traffic filter view (built-in or custom).
type TrafficFilterPreset struct {
	ID          int64               `json:"id"`
	Key         string              `json:"key,omitempty"`
	Name        string              `json:"name"`
	NKey        string              `json:"-"`
	Description string              `json:"description"`
	Builtin     bool                `json:"builtin"`
	Filters     TrafficFilterConfig `json:"filters"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// TrafficFilterPresetInput is the create payload for a custom preset.
type TrafficFilterPresetInput struct {
	Name        string
	Description string
	Filters     TrafficFilterConfig
}

// TrafficFilterPresetPatch updates only the supplied fields of a custom preset.
type TrafficFilterPresetPatch struct {
	Name        *string
	Description *string
	Filters     *TrafficFilterConfig
}

const trafficPresetCols = `id, COALESCE(key,''), name, nkey, description, builtin, filters, created_at, updated_at`

func scanTrafficFilterPreset(row interface{ Scan(...any) error }) (TrafficFilterPreset, error) {
	var p TrafficFilterPreset
	var raw []byte
	if err := row.Scan(&p.ID, &p.Key, &p.Name, &p.NKey, &p.Description, &p.Builtin, &raw, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return p, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p.Filters); err != nil {
			return p, err
		}
	}
	p.Filters = normalizeTrafficFilterConfig(p.Filters)
	return p, nil
}

func trafficPresetName(name string) string { return strings.Join(strings.Fields(name), " ") }

func trafficPresetNKey(name string) string { return strings.ToLower(trafficPresetName(name)) }

func cleanTrafficFilterSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeTrafficFilterConfig(cfg TrafficFilterConfig) TrafficFilterConfig {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.Method = strings.ToUpper(strings.TrimSpace(cfg.Method))
	if cfg.Method == "ALL" {
		cfg.Method = ""
	}
	cfg.Query = strings.TrimSpace(cfg.Query)
	cfg.Body = strings.TrimSpace(cfg.Body)
	cfg.Path = strings.TrimSpace(cfg.Path)
	cfg.Status = strings.ToLower(strings.TrimSpace(cfg.Status))
	if cfg.Status == "all" {
		cfg.Status = ""
	}
	cfg.RespMin = strings.TrimSpace(cfg.RespMin)
	cfg.RespMax = strings.TrimSpace(cfg.RespMax)
	cfg.MimeTypes = cleanTrafficFilterSlice(cfg.MimeTypes)
	cfg.ExcludeHosts = cleanTrafficFilterSlice(cfg.ExcludeHosts)
	cfg.ExcludePaths = cleanTrafficFilterSlice(cfg.ExcludePaths)
	cfg.ExcludeStatus = cleanTrafficFilterSlice(cfg.ExcludeStatus)
	cfg.ExcludeMimes = cleanTrafficFilterSlice(cfg.ExcludeMimes)
	if cfg.ScopeTaskID != nil && *cfg.ScopeTaskID <= 0 {
		cfg.ScopeTaskID = nil
	}
	return cfg
}

func trafficPresetUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// seedDefaultTrafficFilterPresets ensures the shipped built-in traffic filter
// presets exist. Uses ON CONFLICT DO NOTHING on the stable key so restarts are
// idempotent and never fail on existing installations.
func (d *DB) seedDefaultTrafficFilterPresets() error {
	builtins := []struct {
		key         string
		name        string
		description string
		filters     TrafficFilterConfig
	}{
		{
			key:         "hide_static",
			name:        "隐藏静态资源",
			description: "隐藏图片、样式表、字体和音视频等静态资源",
			filters:     TrafficFilterConfig{HideStatic: true},
		},
		{
			key:         "json_api",
			name:        "JSON API 流量",
			description: "聚焦 JSON 接口响应并隐藏静态资源",
			filters:     TrafficFilterConfig{HideStatic: true, MimeTypes: []string{"json"}},
		},
	}
	for _, b := range builtins {
		raw, err := json.Marshal(normalizeTrafficFilterConfig(b.filters))
		if err != nil {
			return err
		}
		if _, err := d.Exec(`
INSERT INTO traffic_filter_presets(key, name, nkey, description, builtin, filters)
VALUES ($1, $2, $3, $4, true, $5::jsonb)
ON CONFLICT DO NOTHING`,
			b.key, b.name, trafficPresetNKey(b.name), b.description, raw,
		); err != nil {
			return fmt.Errorf("seed traffic preset %q: %w", b.key, err)
		}
	}
	return nil
}

// ListTrafficFilterPresets returns built-in presets first, followed by custom
// presets ordered by most recently updated.
func (d *DB) ListTrafficFilterPresets() ([]*TrafficFilterPreset, error) {
	rows, err := d.Query(`SELECT ` + trafficPresetCols + ` FROM traffic_filter_presets ORDER BY builtin DESC, updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TrafficFilterPreset{}
	for rows.Next() {
		p, err := scanTrafficFilterPreset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// GetTrafficFilterPreset returns nil when id does not exist.
func (d *DB) GetTrafficFilterPreset(id int64) (*TrafficFilterPreset, error) {
	p, err := scanTrafficFilterPreset(d.QueryRow(`SELECT `+trafficPresetCols+` FROM traffic_filter_presets WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// CreateTrafficFilterPreset inserts a custom traffic filter preset.
func (d *DB) CreateTrafficFilterPreset(in TrafficFilterPresetInput) (*TrafficFilterPreset, error) {
	name := trafficPresetName(in.Name)
	desc := strings.TrimSpace(in.Description)
	switch {
	case name == "":
		return nil, fmt.Errorf("%w: name is required", ErrTrafficFilterPresetInvalid)
	case utf8.RuneCountInString(name) > MaxTrafficPresetNameRunes:
		return nil, fmt.Errorf("%w: name exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetNameRunes)
	case utf8.RuneCountInString(desc) > MaxTrafficPresetDescRunes:
		return nil, fmt.Errorf("%w: description exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetDescRunes)
	}
	filtersJSON, err := json.Marshal(normalizeTrafficFilterConfig(in.Filters))
	if err != nil {
		return nil, err
	}
	p, err := scanTrafficFilterPreset(d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, filters)
VALUES ($1, $2, $3, false, $4::jsonb)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+trafficPresetCols, name, trafficPresetNKey(name), desc, filtersJSON))
	if err == sql.ErrNoRows {
		return nil, ErrTrafficFilterPresetNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// PatchTrafficFilterPreset updates a custom preset's name, description, or
// filter definition. Built-in presets cannot be modified directly.
func (d *DB) PatchTrafficFilterPreset(id int64, patch TrafficFilterPresetPatch) (*TrafficFilterPreset, error) {
	if patch.Name == nil && patch.Description == nil && patch.Filters == nil {
		return nil, fmt.Errorf("%w: no fields supplied", ErrTrafficFilterPresetInvalid)
	}
	existing, err := d.GetTrafficFilterPreset(id)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, ErrTrafficFilterPresetNotFound
	}
	if existing.Builtin {
		return nil, ErrTrafficFilterPresetBuiltin
	}

	var (
		nameArg *string
		nkeyArg *string
		descArg *string
		filtRaw []byte
	)
	if patch.Name != nil {
		name := trafficPresetName(*patch.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name is required", ErrTrafficFilterPresetInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTrafficPresetNameRunes {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetNameRunes)
		}
		key := trafficPresetNKey(name)
		nameArg = &name
		nkeyArg = &key
	}
	if patch.Description != nil {
		desc := strings.TrimSpace(*patch.Description)
		if utf8.RuneCountInString(desc) > MaxTrafficPresetDescRunes {
			return nil, fmt.Errorf("%w: description exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetDescRunes)
		}
		descArg = &desc
	}
	if patch.Filters != nil {
		raw, err := json.Marshal(normalizeTrafficFilterConfig(*patch.Filters))
		if err != nil {
			return nil, err
		}
		filtRaw = raw
	}

	p, err := scanTrafficFilterPreset(d.QueryRow(`UPDATE traffic_filter_presets
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    filters=CASE WHEN $7 THEN $8::jsonb ELSE filters END
WHERE id=$1 AND NOT builtin
RETURNING `+trafficPresetCols,
		id,
		nameArg != nil, nameArg, nkeyArg,
		descArg != nil, descArg,
		patch.Filters != nil, filtRaw,
	))
	if err == sql.ErrNoRows {
		return nil, ErrTrafficFilterPresetNotFound
	}
	if trafficPresetUniqueViolation(err) {
		return nil, ErrTrafficFilterPresetNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// DeleteTrafficFilterPreset deletes a custom preset by id. Attempting to delete
// a built-in preset returns ErrTrafficFilterPresetBuiltin.
func (d *DB) DeleteTrafficFilterPreset(id int64) (bool, error) {
	existing, err := d.GetTrafficFilterPreset(id)
	if err != nil {
		return false, err
	}
	if existing == nil {
		return false, nil
	}
	if existing.Builtin {
		return false, ErrTrafficFilterPresetBuiltin
	}
	res, err := d.Exec(`DELETE FROM traffic_filter_presets WHERE id=$1 AND NOT builtin`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
