package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxRepeaterTabNameRunes     = 120
	MaxRepeaterTabsPerOwner     = 100
	MaxRepeaterHistoryPerTab    = 200
	DefaultRepeaterHistoryLimit = 100
)

var (
	ErrRepeaterTabInvalid  = errors.New("invalid repeater tab")
	ErrRepeaterTabNotFound = errors.New("repeater tab not found")
	ErrRepeaterTabLimit    = errors.New("repeater tab limit reached")
)

// RepeaterTab is a persisted HTTP Repeater workspace tab owned by a user.
type RepeaterTab struct {
	ID                int64     `json:"id"`
	Owner             string    `json:"owner,omitempty"`
	Name              string    `json:"name"`
	Method            string    `json:"method"`
	Scheme            string    `json:"scheme"`
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	RawRequest        string    `json:"raw_request"`
	TLSVerify         bool      `json:"tls_verify"`
	FollowRedirects   bool      `json:"follow_redirects"`
	AutoContentLength bool      `json:"auto_content_length"`
	RecordTraffic     bool      `json:"record_traffic"`
	SourceTrafficID   string    `json:"source_traffic_id,omitempty"`
	SourceFindingID   *int64    `json:"source_finding_id,omitempty"`
	SourceBindingID   *int64    `json:"source_binding_id,omitempty"`
	LastStatus        int       `json:"last_status"`
	LastLatencyMs     int64     `json:"last_latency_ms"`
	LastRespBytes     int64     `json:"last_resp_bytes"`
	Position          int       `json:"position"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// RepeaterTabInput is the payload for creating a new Repeater tab.
type RepeaterTabInput struct {
	Owner             string
	Name              string
	Method            string
	Scheme            string
	Host              string
	Port              int
	RawRequest        string
	TLSVerify         *bool
	FollowRedirects   *bool
	AutoContentLength *bool
	RecordTraffic     *bool
	SourceTrafficID   string
	SourceFindingID   *int64
	SourceBindingID   *int64
}

// RepeaterTabPatch updates only supplied fields of a Repeater tab.
type RepeaterTabPatch struct {
	Name              *string
	Method            *string
	Scheme            *string
	Host              *string
	Port              *int
	RawRequest        *string
	TLSVerify         *bool
	FollowRedirects   *bool
	AutoContentLength *bool
	RecordTraffic     *bool
	Position          *int
}

// RepeaterHistoryEntry is one persisted send execution within a Repeater tab.
type RepeaterHistoryEntry struct {
	ID                int64     `json:"id"`
	TabID             int64     `json:"tab_id"`
	Seq               int       `json:"seq"`
	Scheme            string    `json:"scheme"`
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	Method            string    `json:"method"`
	URL               string    `json:"url"`
	RawRequest        string    `json:"raw_request"`
	RawResponse       string    `json:"raw_response"`
	Status            int       `json:"status"`
	StatusText        string    `json:"status_text"`
	LatencyMs         int64     `json:"latency_ms"`
	ReqBytes          int64     `json:"req_bytes"`
	RespBytes         int64     `json:"resp_bytes"`
	RecordedTrafficID string    `json:"recorded_traffic_id,omitempty"`
	Error             string    `json:"error,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// RepeaterHistoryInput records a single send result.
type RepeaterHistoryInput struct {
	TabID             int64
	Owner             string
	Scheme            string
	Host              string
	Port              int
	Method            string
	URL               string
	RawRequest        string
	RawResponse       string
	Status            int
	StatusText        string
	LatencyMs         int64
	ReqBytes          int64
	RespBytes         int64
	RecordedTrafficID string
	Error             string
}

const repeaterTabCols = `id, owner, name, method, scheme, host, port, raw_request, tls_verify, follow_redirects, auto_content_length, record_traffic, source_traffic_id, source_finding_id, source_binding_id, last_status, last_latency_ms, last_resp_bytes, position, created_at, updated_at`

const repeaterHistoryCols = `id, tab_id, seq, scheme, host, port, method, url, raw_request, raw_response, status, status_text, latency_ms, req_bytes, resp_bytes, recorded_traffic_id, error, created_at`

func scanRepeaterTab(row interface{ Scan(...any) error }) (RepeaterTab, error) {
	var t RepeaterTab
	var srcFinding, srcBinding sql.NullInt64
	err := row.Scan(
		&t.ID, &t.Owner, &t.Name, &t.Method, &t.Scheme, &t.Host, &t.Port,
		&t.RawRequest, &t.TLSVerify, &t.FollowRedirects, &t.AutoContentLength, &t.RecordTraffic,
		&t.SourceTrafficID, &srcFinding, &srcBinding,
		&t.LastStatus, &t.LastLatencyMs, &t.LastRespBytes, &t.Position,
		&t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return t, err
	}
	if srcFinding.Valid {
		v := srcFinding.Int64
		t.SourceFindingID = &v
	}
	if srcBinding.Valid {
		v := srcBinding.Int64
		t.SourceBindingID = &v
	}
	return t, nil
}

func scanRepeaterHistory(row interface{ Scan(...any) error }) (RepeaterHistoryEntry, error) {
	var h RepeaterHistoryEntry
	err := row.Scan(
		&h.ID, &h.TabID, &h.Seq, &h.Scheme, &h.Host, &h.Port, &h.Method, &h.URL,
		&h.RawRequest, &h.RawResponse, &h.Status, &h.StatusText, &h.LatencyMs,
		&h.ReqBytes, &h.RespBytes, &h.RecordedTrafficID, &h.Error, &h.CreatedAt,
	)
	return h, err
}

func normalizeRepeaterScheme(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "https", nil
	}
	if s != "http" && s != "https" {
		return "", fmt.Errorf("%w: scheme must be http or https", ErrRepeaterTabInvalid)
	}
	return s, nil
}

func defaultRepeaterPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}

func normalizeRepeaterPort(port int, scheme string) (int, error) {
	if port == 0 {
		return defaultRepeaterPort(scheme), nil
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("%w: port must be between 1 and 65535", ErrRepeaterTabInvalid)
	}
	return port, nil
}

func normalizeRepeaterMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if m == "" {
		return "GET"
	}
	if len(m) > 24 {
		m = m[:24]
	}
	return m
}

func normalizeRepeaterName(raw string) string {
	name := strings.Join(strings.Fields(raw), " ")
	if name == "" {
		return "新建重放"
	}
	return truncateRunes(name, MaxRepeaterTabNameRunes)
}

func boolOrDefault(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

// ListRepeaterTabs returns all Repeater tabs owned by owner, ordered by position.
// Fails closed when owner is empty.
func (d *DB) ListRepeaterTabs(owner string) ([]*RepeaterTab, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return []*RepeaterTab{}, nil
	}
	rows, err := d.Query(`SELECT `+repeaterTabCols+`
FROM traffic_repeater_tabs
WHERE owner = $1
ORDER BY position ASC, id ASC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RepeaterTab{}
	for rows.Next() {
		t, err := scanRepeaterTab(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// GetRepeaterTab returns the tab if it exists and is owned by owner, else nil.
func (d *DB) GetRepeaterTab(id int64, owner string) (*RepeaterTab, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || id <= 0 {
		return nil, nil
	}
	t, err := scanRepeaterTab(d.QueryRow(`SELECT `+repeaterTabCols+`
FROM traffic_repeater_tabs
WHERE id = $1 AND owner = $2`, id, owner))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// CreateRepeaterTab inserts a new Repeater tab owned by in.Owner.
func (d *DB) CreateRepeaterTab(in RepeaterTabInput) (*RepeaterTab, error) {
	owner := strings.TrimSpace(in.Owner)
	if owner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrRepeaterTabInvalid)
	}
	scheme, err := normalizeRepeaterScheme(in.Scheme)
	if err != nil {
		return nil, err
	}
	port, err := normalizeRepeaterPort(in.Port, scheme)
	if err != nil {
		return nil, err
	}
	name := normalizeRepeaterName(in.Name)
	method := normalizeRepeaterMethod(in.Method)
	host := strings.TrimSpace(in.Host)
	rawReq := utf8Clean(in.RawRequest)
	tlsVerify := boolOrDefault(in.TLSVerify, false)
	followRedirects := boolOrDefault(in.FollowRedirects, false)
	autoContentLength := boolOrDefault(in.AutoContentLength, true)
	recordTraffic := boolOrDefault(in.RecordTraffic, true)

	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM traffic_repeater_tabs WHERE owner = $1`, owner).Scan(&count); err != nil {
		return nil, err
	}
	if count >= MaxRepeaterTabsPerOwner {
		return nil, ErrRepeaterTabLimit
	}

	var nextPos int
	if err := d.QueryRow(`SELECT COALESCE(MAX(position), -1) + 1 FROM traffic_repeater_tabs WHERE owner = $1`, owner).Scan(&nextPos); err != nil {
		return nil, err
	}

	var srcFinding, srcBinding any
	if in.SourceFindingID != nil && *in.SourceFindingID > 0 {
		srcFinding = *in.SourceFindingID
	}
	if in.SourceBindingID != nil && *in.SourceBindingID > 0 {
		srcBinding = *in.SourceBindingID
	}

	t, err := scanRepeaterTab(d.QueryRow(`
INSERT INTO traffic_repeater_tabs(
    owner, name, method, scheme, host, port, raw_request,
    tls_verify, follow_redirects, auto_content_length, record_traffic,
    source_traffic_id, source_finding_id, source_binding_id, position
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
RETURNING `+repeaterTabCols,
		owner, name, method, scheme, host, port, rawReq,
		tlsVerify, followRedirects, autoContentLength, recordTraffic,
		strings.TrimSpace(in.SourceTrafficID), srcFinding, srcBinding, nextPos,
	))
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateRepeaterTab patches an owned Repeater tab.
func (d *DB) UpdateRepeaterTab(id int64, owner string, patch RepeaterTabPatch) (*RepeaterTab, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || id <= 0 {
		return nil, ErrRepeaterTabNotFound
	}
	existing, err := d.GetRepeaterTab(id, owner)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, ErrRepeaterTabNotFound
	}

	name := existing.Name
	if patch.Name != nil {
		trimmed := strings.Join(strings.Fields(*patch.Name), " ")
		if trimmed == "" {
			return nil, fmt.Errorf("%w: name is required", ErrRepeaterTabInvalid)
		}
		if utf8.RuneCountInString(trimmed) > MaxRepeaterTabNameRunes {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrRepeaterTabInvalid, MaxRepeaterTabNameRunes)
		}
		name = trimmed
	}

	scheme := existing.Scheme
	if patch.Scheme != nil {
		scheme, err = normalizeRepeaterScheme(*patch.Scheme)
		if err != nil {
			return nil, err
		}
	}

	port := existing.Port
	if patch.Port != nil {
		port, err = normalizeRepeaterPort(*patch.Port, scheme)
		if err != nil {
			return nil, err
		}
	}

	method := existing.Method
	if patch.Method != nil {
		method = normalizeRepeaterMethod(*patch.Method)
	}

	host := existing.Host
	if patch.Host != nil {
		host = strings.TrimSpace(*patch.Host)
	}

	rawReq := existing.RawRequest
	if patch.RawRequest != nil {
		rawReq = utf8Clean(*patch.RawRequest)
	}

	tlsVerify := existing.TLSVerify
	if patch.TLSVerify != nil {
		tlsVerify = *patch.TLSVerify
	}
	followRedirects := existing.FollowRedirects
	if patch.FollowRedirects != nil {
		followRedirects = *patch.FollowRedirects
	}
	autoContentLength := existing.AutoContentLength
	if patch.AutoContentLength != nil {
		autoContentLength = *patch.AutoContentLength
	}
	recordTraffic := existing.RecordTraffic
	if patch.RecordTraffic != nil {
		recordTraffic = *patch.RecordTraffic
	}
	position := existing.Position
	if patch.Position != nil {
		position = *patch.Position
	}

	t, err := scanRepeaterTab(d.QueryRow(`
UPDATE traffic_repeater_tabs
SET name = $3,
    method = $4,
    scheme = $5,
    host = $6,
    port = $7,
    raw_request = $8,
    tls_verify = $9,
    follow_redirects = $10,
    auto_content_length = $11,
    record_traffic = $12,
    position = $13
WHERE id = $1 AND owner = $2
RETURNING `+repeaterTabCols,
		id, owner, name, method, scheme, host, port, rawReq,
		tlsVerify, followRedirects, autoContentLength, recordTraffic, position,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRepeaterTabNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DuplicateRepeaterTab clones an existing owned tab (without history).
func (d *DB) DuplicateRepeaterTab(id int64, owner string) (*RepeaterTab, error) {
	existing, err := d.GetRepeaterTab(id, owner)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, ErrRepeaterTabNotFound
	}
	copyName := truncateRunes(existing.Name+" (副本)", MaxRepeaterTabNameRunes)
	tlsVerify := existing.TLSVerify
	followRedirects := existing.FollowRedirects
	autoContentLength := existing.AutoContentLength
	recordTraffic := existing.RecordTraffic
	return d.CreateRepeaterTab(RepeaterTabInput{
		Owner:             existing.Owner,
		Name:              copyName,
		Method:            existing.Method,
		Scheme:            existing.Scheme,
		Host:              existing.Host,
		Port:              existing.Port,
		RawRequest:        existing.RawRequest,
		TLSVerify:         &tlsVerify,
		FollowRedirects:   &followRedirects,
		AutoContentLength: &autoContentLength,
		RecordTraffic:     &recordTraffic,
		SourceTrafficID:   existing.SourceTrafficID,
		SourceFindingID:   existing.SourceFindingID,
		SourceBindingID:   existing.SourceBindingID,
	})
}

// DeleteRepeaterTab deletes an owned Repeater tab (history cascades).
func (d *DB) DeleteRepeaterTab(id int64, owner string) (bool, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || id <= 0 {
		return false, nil
	}
	res, err := d.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1 AND owner = $2`, id, owner)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListRepeaterHistory returns send history for an owned tab, newest first.
func (d *DB) ListRepeaterHistory(tabID int64, owner string, limit int) ([]*RepeaterHistoryEntry, error) {
	tab, err := d.GetRepeaterTab(tabID, owner)
	if err != nil {
		return nil, err
	}
	if tab == nil {
		return nil, ErrRepeaterTabNotFound
	}
	if limit <= 0 || limit > MaxRepeaterHistoryPerTab {
		limit = DefaultRepeaterHistoryLimit
	}
	rows, err := d.Query(`SELECT `+repeaterHistoryCols+`
FROM traffic_repeater_history
WHERE tab_id = $1
ORDER BY seq DESC
LIMIT $2`, tabID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RepeaterHistoryEntry{}
	for rows.Next() {
		h, err := scanRepeaterHistory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &h)
	}
	return out, rows.Err()
}

// GetRepeaterHistoryEntry fetches a single history entry if its parent tab is owned by owner.
func (d *DB) GetRepeaterHistoryEntry(historyID int64, owner string) (*RepeaterHistoryEntry, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || historyID <= 0 {
		return nil, nil
	}
	h, err := scanRepeaterHistory(d.QueryRow(`
SELECT h.id, h.tab_id, h.seq, h.scheme, h.host, h.port, h.method, h.url,
       h.raw_request, h.raw_response, h.status, h.status_text, h.latency_ms,
       h.req_bytes, h.resp_bytes, h.recorded_traffic_id, h.error, h.created_at
FROM traffic_repeater_history h
JOIN traffic_repeater_tabs t ON t.id = h.tab_id
WHERE h.id = $1 AND t.owner = $2`, historyID, owner))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// AppendRepeaterHistory inserts a new history entry for an owned tab, updates
// the parent tab's last status/latency/size, and prunes entries past MaxRepeaterHistoryPerTab.
func (d *DB) AppendRepeaterHistory(ctx context.Context, in RepeaterHistoryInput) (*RepeaterHistoryEntry, error) {
	owner := strings.TrimSpace(in.Owner)
	if owner == "" || in.TabID <= 0 {
		return nil, ErrRepeaterTabNotFound
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var lockedID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM traffic_repeater_tabs WHERE id = $1 AND owner = $2 FOR UPDATE`, in.TabID, owner).Scan(&lockedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRepeaterTabNotFound
		}
		return nil, err
	}

	var nextSeq int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM traffic_repeater_history WHERE tab_id = $1`, in.TabID).Scan(&nextSeq); err != nil {
		return nil, err
	}

	method := normalizeRepeaterMethod(in.Method)
	h, err := scanRepeaterHistory(tx.QueryRowContext(ctx, `
INSERT INTO traffic_repeater_history(
    tab_id, seq, scheme, host, port, method, url,
    raw_request, raw_response, status, status_text, latency_ms,
    req_bytes, resp_bytes, recorded_traffic_id, error
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING `+repeaterHistoryCols,
		in.TabID, nextSeq, strings.ToLower(strings.TrimSpace(in.Scheme)), strings.TrimSpace(in.Host), in.Port,
		method, utf8Clean(in.URL), utf8Clean(in.RawRequest), utf8Clean(in.RawResponse),
		in.Status, utf8Clean(in.StatusText), in.LatencyMs, in.ReqBytes, in.RespBytes,
		strings.TrimSpace(in.RecordedTrafficID), utf8Clean(in.Error),
	))
	if err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE traffic_repeater_tabs
SET method = $2,
    last_status = $3,
    last_latency_ms = $4,
    last_resp_bytes = $5
WHERE id = $1`, in.TabID, method, in.Status, in.LatencyMs, in.RespBytes); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM traffic_repeater_history
WHERE tab_id = $1 AND seq <= $2`, in.TabID, nextSeq-MaxRepeaterHistoryPerTab); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &h, nil
}
