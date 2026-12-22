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

	TrafficPresetVisibilityPrivate  = "private"
	TrafficPresetVisibilityShared   = "shared"
	legacyTrafficPresetOwnerLiteral = "ARTEX"
)

var (
	ErrTrafficFilterPresetInvalid      = errors.New("invalid traffic filter preset")
	ErrTrafficFilterPresetNameConflict = errors.New("traffic filter preset name already exists")
	ErrTrafficFilterPresetNotFound     = errors.New("traffic filter preset not found")
	ErrTrafficFilterPresetBuiltin      = errors.New("built-in traffic filter preset cannot be modified or deleted")
	ErrTrafficFilterPresetForbidden    = errors.New("traffic filter preset belongs to another owner")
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
	Owner       string              `json:"owner,omitempty"`
	Visibility  string              `json:"visibility"`
	Filters     TrafficFilterConfig `json:"filters"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// TrafficFilterPresetInput is the create payload for a custom preset.
type TrafficFilterPresetInput struct {
	Name        string
	Description string
	Owner       string
	Visibility  string
	Filters     TrafficFilterConfig
}

// TrafficFilterPresetPatch updates only the supplied fields of a custom preset.
type TrafficFilterPresetPatch struct {
	Name        *string
	Description *string
	Visibility  *string
	Filters     *TrafficFilterConfig
}

const trafficPresetCols = `id, COALESCE(key,''), name, nkey, description, builtin, owner, visibility, filters, created_at, updated_at`

func scanTrafficFilterPreset(row interface{ Scan(...any) error }) (TrafficFilterPreset, error) {
	var p TrafficFilterPreset
	var raw []byte
	if err := row.Scan(&p.ID, &p.Key, &p.Name, &p.NKey, &p.Description, &p.Builtin, &p.Owner, &p.Visibility, &raw, &p.CreatedAt, &p.UpdatedAt); err != nil {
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

func normalizeTrafficPresetVisibility(raw, fallback string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return fallback, nil
	}
	switch v {
	case TrafficPresetVisibilityPrivate, TrafficPresetVisibilityShared:
		return v, nil
	default:
		return "", fmt.Errorf("%w: visibility must be %q or %q", ErrTrafficFilterPresetInvalid, TrafficPresetVisibilityPrivate, TrafficPresetVisibilityShared)
	}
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

func (d *DB) trafficPresetBuiltinNameExists(nkey string) (bool, error) {
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM traffic_filter_presets WHERE builtin = true AND nkey = $1)`, nkey).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= max {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func disambiguatedLegacyPresetName(base string, id int64, attempt int) string {
	var suffix string
	if attempt <= 1 {
		suffix = fmt.Sprintf(" (旧预设 #%d)", id)
	} else {
		suffix = fmt.Sprintf(" (旧预设 #%d-%d)", id, attempt)
	}
	maxBase := MaxTrafficPresetNameRunes - utf8.RuneCountInString(suffix)
	if maxBase <= 0 {
		return truncateRunes(strings.TrimSpace(suffix), MaxTrafficPresetNameRunes)
	}
	trimmed := truncateRunes(trafficPresetName(base), maxBase)
	if trimmed == "" {
		trimmed = truncateRunes("旧预设", maxBase)
	}
	if trimmed == "" {
		return truncateRunes(strings.TrimSpace(suffix), MaxTrafficPresetNameRunes)
	}
	return trimmed + suffix
}

// claimLegacyTrafficFilterPresetsTx assigns unclaimed legacy custom presets
// (owner = ” or historical literal 'ARTEX') to owner inside an existing SQL
// transaction, preserving their private visibility and disambiguating any rare
// per-owner name collision so migration never fails closed on existing data.
func claimLegacyTrafficFilterPresetsTx(tx *sql.Tx, owner string) (int64, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || strings.EqualFold(owner, legacyTrafficPresetOwnerLiteral) {
		return 0, nil
	}
	type legacyRow struct {
		id         int64
		name       string
		nkey       string
		visibility string
	}
	rows, err := tx.Query(`
SELECT id, name, nkey, visibility
FROM traffic_filter_presets
WHERE builtin = false AND (owner = '' OR owner = $1)
ORDER BY id ASC
FOR UPDATE`, legacyTrafficPresetOwnerLiteral)
	if err != nil {
		return 0, err
	}
	var legacy []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.id, &r.name, &r.nkey, &r.visibility); err != nil {
			rows.Close()
			return 0, err
		}
		legacy = append(legacy, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(legacy) == 0 {
		return 0, nil
	}

	var claimed int64
	for _, r := range legacy {
		targetName := r.name
		targetNKey := r.nkey
		for attempt := 0; ; attempt++ {
			var conflict bool
			if err := tx.QueryRow(`
SELECT EXISTS(
    SELECT 1 FROM traffic_filter_presets
    WHERE id <> $1
      AND nkey = $2
      AND (builtin = true OR owner = $3 OR ($4 = 'shared' AND visibility = 'shared'))
)`, r.id, targetNKey, owner, r.visibility).Scan(&conflict); err != nil {
				return 0, err
			}
			if !conflict {
				break
			}
			targetName = disambiguatedLegacyPresetName(r.name, r.id, attempt+1)
			targetNKey = trafficPresetNKey(targetName)
		}
		if _, err := tx.Exec(`
UPDATE traffic_filter_presets
SET owner = $2,
    name = $3,
    nkey = $4
WHERE id = $1 AND builtin = false`, r.id, owner, targetName, targetNKey); err != nil {
			return 0, err
		}
		claimed++
	}
	return claimed, nil
}

// ClaimLegacyTrafficFilterPresets transfers any unclaimed legacy custom presets
// (owner = ” or historical literal 'ARTEX') to the specified real user ID.
func (d *DB) ClaimLegacyTrafficFilterPresets(owner string) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := claimLegacyTrafficFilterPresetsTx(tx, owner)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// migrateLegacyTrafficFilterPresets migrates pre-ownership custom presets
// safely to the earliest active admin account's real user ID when accounts
// already exist. If no active admin exists yet (e.g. awaiting first-time
// MigrateLegacyAdmin), legacy rows are normalized to owner=” (unclaimed,
// private, fail-closed) until the first admin completes migration.
func (d *DB) migrateLegacyTrafficFilterPresets() error {
	var hasLegacy bool
	if err := d.QueryRow(`
SELECT EXISTS(
    SELECT 1 FROM traffic_filter_presets
    WHERE builtin = false AND (owner = '' OR owner = $1)
)`, legacyTrafficPresetOwnerLiteral).Scan(&hasLegacy); err != nil {
		return err
	}
	if !hasLegacy {
		return nil
	}
	var adminID string
	err := d.QueryRow(`
SELECT id FROM users
WHERE role = $1 AND is_active = true
ORDER BY created_at ASC, id ASC
LIMIT 1`, RoleAdmin).Scan(&adminID)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = d.Exec(`
UPDATE traffic_filter_presets
SET owner = ''
WHERE builtin = false AND owner = $1`, legacyTrafficPresetOwnerLiteral)
		return err
	}
	if err != nil {
		return err
	}
	_, err = d.ClaimLegacyTrafficFilterPresets(adminID)
	return err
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
INSERT INTO traffic_filter_presets(key, name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, $3, $4, true, '', 'shared', $5::jsonb)
ON CONFLICT DO NOTHING`,
			b.key, b.name, trafficPresetNKey(b.name), b.description, raw,
		); err != nil {
			return fmt.Errorf("seed traffic preset %q: %w", b.key, err)
		}
	}
	return nil
}

// ListTrafficFilterPresets returns built-in presets, explicitly shared custom
// presets, and private custom presets owned by owner. When owner is empty,
// private presets are never returned (fail-closed).
func (d *DB) ListTrafficFilterPresets(owner string) ([]*TrafficFilterPreset, error) {
	owner = strings.TrimSpace(owner)
	rows, err := d.Query(`SELECT `+trafficPresetCols+`
FROM traffic_filter_presets
WHERE builtin = true
   OR visibility = $1
   OR ($2 <> '' AND owner = $2)
ORDER BY builtin DESC, updated_at DESC, id DESC`, TrafficPresetVisibilityShared, owner)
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

// CreateTrafficFilterPreset inserts a custom traffic filter preset owned by
// in.Owner. Visibility defaults to "private" when omitted.
func (d *DB) CreateTrafficFilterPreset(in TrafficFilterPresetInput) (*TrafficFilterPreset, error) {
	name := trafficPresetName(in.Name)
	desc := strings.TrimSpace(in.Description)
	owner := strings.TrimSpace(in.Owner)
	visibility, err := normalizeTrafficPresetVisibility(in.Visibility, TrafficPresetVisibilityPrivate)
	if err != nil {
		return nil, err
	}
	switch {
	case name == "":
		return nil, fmt.Errorf("%w: name is required", ErrTrafficFilterPresetInvalid)
	case owner == "":
		return nil, fmt.Errorf("%w: owner is required", ErrTrafficFilterPresetInvalid)
	case utf8.RuneCountInString(name) > MaxTrafficPresetNameRunes:
		return nil, fmt.Errorf("%w: name exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetNameRunes)
	case utf8.RuneCountInString(desc) > MaxTrafficPresetDescRunes:
		return nil, fmt.Errorf("%w: description exceeds %d characters", ErrTrafficFilterPresetInvalid, MaxTrafficPresetDescRunes)
	}
	nkey := trafficPresetNKey(name)
	if isBuiltinName, err := d.trafficPresetBuiltinNameExists(nkey); err != nil {
		return nil, err
	} else if isBuiltinName {
		return nil, ErrTrafficFilterPresetNameConflict
	}
	filtersJSON, err := json.Marshal(normalizeTrafficFilterConfig(in.Filters))
	if err != nil {
		return nil, err
	}
	p, err := scanTrafficFilterPreset(d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, $3, false, $4, $5, $6::jsonb)
RETURNING `+trafficPresetCols, name, nkey, desc, owner, visibility, filtersJSON))
	if trafficPresetUniqueViolation(err) {
		return nil, ErrTrafficFilterPresetNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// PatchTrafficFilterPreset updates a custom preset's name, description,
// visibility, or filter definition. Built-in presets cannot be modified, and
// only the preset owner may modify a custom preset.
func (d *DB) PatchTrafficFilterPreset(id int64, owner string, patch TrafficFilterPresetPatch) (*TrafficFilterPreset, error) {
	if patch.Name == nil && patch.Description == nil && patch.Visibility == nil && patch.Filters == nil {
		return nil, fmt.Errorf("%w: no fields supplied", ErrTrafficFilterPresetInvalid)
	}
	owner = strings.TrimSpace(owner)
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
	if existing.Owner != owner {
		if existing.Visibility == TrafficPresetVisibilityPrivate {
			return nil, ErrTrafficFilterPresetNotFound
		}
		return nil, ErrTrafficFilterPresetForbidden
	}

	var (
		nameArg *string
		nkeyArg *string
		descArg *string
		visArg  *string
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
		if isBuiltinName, err := d.trafficPresetBuiltinNameExists(key); err != nil {
			return nil, err
		} else if isBuiltinName {
			return nil, ErrTrafficFilterPresetNameConflict
		}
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
	if patch.Visibility != nil {
		vis, err := normalizeTrafficPresetVisibility(*patch.Visibility, "")
		if err != nil || vis == "" {
			return nil, fmt.Errorf("%w: visibility must be %q or %q", ErrTrafficFilterPresetInvalid, TrafficPresetVisibilityPrivate, TrafficPresetVisibilityShared)
		}
		visArg = &vis
	}
	if patch.Filters != nil {
		raw, err := json.Marshal(normalizeTrafficFilterConfig(*patch.Filters))
		if err != nil {
			return nil, err
		}
		filtRaw = raw
	}

	p, err := scanTrafficFilterPreset(d.QueryRow(`UPDATE traffic_filter_presets
SET name=CASE WHEN $3 THEN $4::text ELSE name END,
    nkey=CASE WHEN $3 THEN $5::text ELSE nkey END,
    description=CASE WHEN $6 THEN $7::text ELSE description END,
    visibility=CASE WHEN $8 THEN $9::text ELSE visibility END,
    filters=CASE WHEN $10 THEN $11::jsonb ELSE filters END
WHERE id=$1 AND NOT builtin AND owner=$2
RETURNING `+trafficPresetCols,
		id, owner,
		nameArg != nil, nameArg, nkeyArg,
		descArg != nil, descArg,
		visArg != nil, visArg,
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

// DeleteTrafficFilterPreset deletes a custom preset by id if it belongs to
// owner. Built-in presets return ErrTrafficFilterPresetBuiltin; private presets
// owned by another user return (false, nil); shared presets owned by another
// user return ErrTrafficFilterPresetForbidden.
func (d *DB) DeleteTrafficFilterPreset(id int64, owner string) (bool, error) {
	owner = strings.TrimSpace(owner)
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
	if existing.Owner != owner {
		if existing.Visibility == TrafficPresetVisibilityPrivate {
			return false, nil
		}
		return false, ErrTrafficFilterPresetForbidden
	}
	res, err := d.Exec(`DELETE FROM traffic_filter_presets WHERE id=$1 AND NOT builtin AND owner=$2`, id, owner)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
