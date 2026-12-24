package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redact"
)

// Rule status values for soft-delete revocation.
const (
	RuleStatusActive  = "active"
	RuleStatusRevoked = "revoked"
)

// Sentinel errors for governed policy mutations.
var (
	ErrRuleNotFound     = errors.New("rule not found")
	ErrRuleRevoked      = errors.New("rule is already revoked")
	ErrReasonRequired   = errors.New("change reason is required")
	ErrAuditWriteFailed = errors.New("governance audit write failed")
)

// GovernanceAuditEvent represents one immutable row in governance_audit_events.
type GovernanceAuditEvent struct {
	ID             int64           `json:"id"`
	EventID        string          `json:"event_id"`
	ResourceType   string          `json:"resource_type"`
	ResourceID     string          `json:"resource_id"`
	Action         string          `json:"action"`
	Actor          string          `json:"actor"`
	ActorRole      string          `json:"actor_role"`
	DecidedAt      time.Time       `json:"decided_at"`
	Reason         string          `json:"reason"`
	BeforeSnapshot json.RawMessage `json:"before_snapshot"`
	AfterSnapshot  json.RawMessage `json:"after_snapshot"`
}

// GovernanceAuditInput carries actor metadata and change reason for an audited
// mutation.
type GovernanceAuditInput struct {
	Actor     string
	ActorRole string
	Reason    string
}

func normalizeAuditInput(in GovernanceAuditInput) GovernanceAuditInput {
	in.Actor = strings.TrimSpace(in.Actor)
	if in.Actor == "" {
		in.Actor = "ARTEX"
	}
	in.ActorRole = strings.TrimSpace(in.ActorRole)
	if in.ActorRole == "" {
		in.ActorRole = "admin"
	}
	in.Reason = strings.TrimSpace(in.Reason)
	return in
}

// GovernanceAuditFilter filters rows returned by ListGovernanceAuditEvents.
type GovernanceAuditFilter struct {
	ResourceType string
	ResourceID   string
	Action       string
	Actor        string
	From         *time.Time
	To           *time.Time
	ToBefore     *time.Time
}

// SetAuditWriteHook installs a test-only hook invoked inside
// InsertGovernanceAuditEventTx. Pass nil to clear.
func (d *DB) SetAuditWriteHook(fn func(tx *sql.Tx, ev GovernanceAuditEvent) error) {
	d.auditWriteHook = fn
}

func newGovernanceEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evt-%d", time.Now().UnixNano())
	}
	return "evt-" + hex.EncodeToString(b[:])
}

func marshalSnapshot(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	if raw, ok := v.(json.RawMessage); ok {
		if len(raw) == 0 {
			return nil, nil
		}
		return raw, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func nullableJSONParam(raw json.RawMessage) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return []byte(raw)
}

const governanceAuditCols = `id, event_id, resource_type, resource_id, action, actor, actor_role, decided_at, reason, before_snapshot, after_snapshot`

func scanGovernanceAuditEvent(row interface{ Scan(...any) error }) (GovernanceAuditEvent, error) {
	var ev GovernanceAuditEvent
	var before, after []byte
	err := row.Scan(
		&ev.ID,
		&ev.EventID,
		&ev.ResourceType,
		&ev.ResourceID,
		&ev.Action,
		&ev.Actor,
		&ev.ActorRole,
		&ev.DecidedAt,
		&ev.Reason,
		&before,
		&after,
	)
	if err != nil {
		return ev, err
	}
	if len(before) > 0 {
		ev.BeforeSnapshot = json.RawMessage(before)
	}
	if len(after) > 0 {
		ev.AfterSnapshot = json.RawMessage(after)
	}
	return ev, nil
}

// InsertGovernanceAuditEventTx writes one append-only audit row inside tx.
// Callers MUST roll back tx if this returns a non-nil error (fail-closed).
func (d *DB) InsertGovernanceAuditEventTx(ctx context.Context, tx *sql.Tx, ev GovernanceAuditEvent) (GovernanceAuditEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(ev.EventID) == "" {
		ev.EventID = newGovernanceEventID()
	}
	in := normalizeAuditInput(GovernanceAuditInput{
		Actor:     ev.Actor,
		ActorRole: ev.ActorRole,
		Reason:    ev.Reason,
	})
	ev.Actor = in.Actor
	ev.ActorRole = in.ActorRole
	ev.Reason = redact.Default().Redact(in.Reason)

	if d.auditWriteHook != nil {
		if err := d.auditWriteHook(tx, ev); err != nil {
			return GovernanceAuditEvent{}, fmt.Errorf("%w: %w", ErrAuditWriteFailed, err)
		}
	}

	var decidedAt any
	if !ev.DecidedAt.IsZero() {
		decidedAt = ev.DecidedAt.UTC()
	}
	var row *sql.Row
	if decidedAt != nil {
		row = tx.QueryRowContext(ctx, `
INSERT INTO governance_audit_events(
    event_id, resource_type, resource_id, action, actor, actor_role, decided_at, reason, before_snapshot, after_snapshot
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
RETURNING `+governanceAuditCols,
			ev.EventID, ev.ResourceType, ev.ResourceID, ev.Action,
			ev.Actor, ev.ActorRole, decidedAt, ev.Reason,
			nullableJSONParam(ev.BeforeSnapshot), nullableJSONParam(ev.AfterSnapshot),
		)
	} else {
		row = tx.QueryRowContext(ctx, `
INSERT INTO governance_audit_events(
    event_id, resource_type, resource_id, action, actor, actor_role, reason, before_snapshot, after_snapshot
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING `+governanceAuditCols,
			ev.EventID, ev.ResourceType, ev.ResourceID, ev.Action,
			ev.Actor, ev.ActorRole, ev.Reason,
			nullableJSONParam(ev.BeforeSnapshot), nullableJSONParam(ev.AfterSnapshot),
		)
	}
	out, err := scanGovernanceAuditEvent(row)
	if err != nil {
		return GovernanceAuditEvent{}, fmt.Errorf("%w: %w", ErrAuditWriteFailed, err)
	}
	return out, nil
}

func createAuditedRule[T any](
	ctx context.Context,
	d *DB,
	audit GovernanceAuditInput,
	resourceType string,
	insert func(ctx context.Context, tx *sql.Tx) (T, error),
	resourceID func(T) string,
) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback() //nolint:errcheck

	rule, err := insert(ctx, tx)
	if err != nil {
		return zero, err
	}
	afterSnap, err := marshalSnapshot(redactRuleSnapshot(rule))
	if err != nil {
		return zero, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:  resourceType,
		ResourceID:    resourceID(rule),
		Action:        "rule.created",
		Actor:         in.Actor,
		ActorRole:     in.ActorRole,
		Reason:        in.Reason,
		AfterSnapshot: afterSnap,
	}); err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return rule, nil
}

func mutateAuditedRule[T any](
	ctx context.Context,
	d *DB,
	audit GovernanceAuditInput,
	resourceType, resourceID, action string,
	lock func(ctx context.Context, tx *sql.Tx) (T, error),
	status func(T) string,
	validate func(before T, in GovernanceAuditInput) error,
	update func(ctx context.Context, tx *sql.Tx, in GovernanceAuditInput) (T, error),
) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := lock(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrRuleNotFound
	}
	if err != nil {
		return zero, err
	}
	if status(beforeRule) == RuleStatusRevoked {
		return zero, ErrRuleRevoked
	}
	if validate != nil {
		if err := validate(beforeRule, in); err != nil {
			return zero, err
		}
	}

	afterRule, err := update(ctx, tx, in)
	if err != nil {
		return zero, err
	}
	beforeSnap, err := marshalSnapshot(redactRuleSnapshot(beforeRule))
	if err != nil {
		return zero, err
	}
	afterSnap, err := marshalSnapshot(redactRuleSnapshot(afterRule))
	if err != nil {
		return zero, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   resourceType,
		ResourceID:     resourceID,
		Action:         action,
		Actor:          in.Actor,
		ActorRole:      in.ActorRole,
		Reason:         in.Reason,
		BeforeSnapshot: beforeSnap,
		AfterSnapshot:  afterSnap,
	}); err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return afterRule, nil
}

// ListGovernanceAuditEvents returns one 1-based page of immutable audit events
// ordered newest-first, along with the total matching count.
func (d *DB) ListGovernanceAuditEvents(ctx context.Context, page, size int, filter GovernanceAuditFilter) ([]GovernanceAuditEvent, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	offset := (page - 1) * size

	conditions := make([]string, 0, 6)
	args := make([]any, 0, 8)
	addEq := func(col, val string) {
		val = strings.TrimSpace(val)
		if val != "" {
			args = append(args, val)
			conditions = append(conditions, fmt.Sprintf("%s=$%d", col, len(args)))
		}
	}
	addEq("resource_type", filter.ResourceType)
	addEq("resource_id", filter.ResourceID)
	addEq("action", filter.Action)
	addEq("actor", filter.Actor)
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		conditions = append(conditions, fmt.Sprintf("decided_at >= $%d", len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		conditions = append(conditions, fmt.Sprintf("decided_at <= $%d", len(args)))
	}
	if filter.ToBefore != nil {
		args = append(args, filter.ToBefore.UTC())
		conditions = append(conditions, fmt.Sprintf("decided_at < $%d", len(args)))
	}

	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}

	var total int
	if err := d.QueryRowContext(ctx, "SELECT COUNT(*) FROM governance_audit_events"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limitArg := len(args) + 1
	offsetArg := limitArg + 1
	query := "SELECT " + governanceAuditCols + " FROM governance_audit_events" + where +
		fmt.Sprintf(" ORDER BY decided_at DESC, id DESC LIMIT $%d OFFSET $%d", limitArg, offsetArg)
	args = append(args, size, offset)

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []GovernanceAuditEvent{}
	for rows.Next() {
		ev, err := scanGovernanceAuditEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

// RedactedValue is the canonical placeholder written into audit snapshots in
// place of secrets such as API keys, webhook tokens, or passwords.
const RedactedValue = "[REDACTED]"

// isSensitiveKey reports whether a configuration key name likely holds a secret.
func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	if strings.HasSuffix(k, "_hint") || strings.HasPrefix(k, "has_") || k == "session_header_key" {
		return false
	}
	if strings.HasSuffix(k, "_key") {
		return true
	}
	for _, needle := range []string{"secret", "token", "password", "passwd", "api_key", "apikey", "private_key", "credential", "auth_header", "authorization"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// isURLKey reports whether a configuration key name likely holds a URL or endpoint.
func isURLKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	for _, needle := range []string{"url", "endpoint", "webhook"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// RedactURL restricts an audited URL to its non-sensitive scheme, host, and path
// components, stripping userinfo, query parameters, and fragments. When parsing
// fails or the URL lacks scheme/host, it returns RedactedValue so raw text is
// never retained in append-only audit logs.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactedValue
	}
	return (&url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   u.Path,
	}).String()
}

// RedactProxyURL restricts an audited proxy URL to its non-sensitive scheme and
// host (including port), stripping credentials, path, query parameters, and
// fragments. Unparseable or incomplete proxy values return RedactedValue.
func RedactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactedValue
	}
	return (&url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
	}).String()
}

// RedactSettingsMap returns a copy of settings with secret values, URLs, and
// proxy credentials redacted.
func RedactSettingsMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		switch {
		case isSensitiveKey(k):
			if strings.TrimSpace(v) != "" {
				out[k] = RedactedValue
			} else {
				out[k] = ""
			}
		case strings.Contains(strings.ToLower(k), "proxy"):
			out[k] = RedactProxyURL(v)
		case isURLKey(k):
			out[k] = RedactURL(v)
		default:
			out[k] = v
		}
	}
	return out
}

// RedactConfigMap recursively redacts secret keys (explicitly named or matching
// sensitive key patterns) from a generic map before serializing an audit snapshot.
func RedactConfigMap(in map[string]any, extraSecretKeys []string) map[string]any {
	if in == nil {
		return nil
	}
	extra := make(map[string]bool, len(extraSecretKeys))
	for _, k := range extraSecretKeys {
		extra[strings.ToLower(strings.TrimSpace(k))] = true
	}
	return redactMapRecursive(in, extra)
}

func redactValueRecursive(v any, extra map[string]bool) any {
	switch typed := v.(type) {
	case map[string]any:
		return redactMapRecursive(typed, extra)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactValueRecursive(item, extra)
		}
		return out
	default:
		return v
	}
}

func redactMapRecursive(in map[string]any, extra map[string]bool) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if extra[lk] || isSensitiveKey(k) {
			if v == nil || v == "" {
				out[k] = ""
			} else {
				out[k] = RedactedValue
			}
			continue
		}
		if strings.Contains(lk, "proxy") {
			if s, ok := v.(string); ok {
				out[k] = RedactProxyURL(s)
				continue
			}
		}
		if isURLKey(k) {
			if s, ok := v.(string); ok {
				out[k] = RedactURL(s)
				continue
			}
		}
		out[k] = redactValueRecursive(v, extra)
	}
	return out
}

// RedactLLMProfile returns a secret-free snapshot map for an LLMProfile.
func RedactLLMProfile(p *LLMProfile) map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{
		"id":                 p.ID,
		"name":               p.Name,
		"format":             p.Format,
		"base_url":           RedactURL(p.BaseURL),
		"proxy":              RedactProxyURL(p.Proxy),
		"model":              p.Model,
		"has_api_key":        p.APIKey != "" || p.APIKeyHint != "",
		"api_key_hint":       p.APIKeyHint,
		"is_default":         p.IsDefault,
		"rate_per_second":    p.RatePerSecond,
		"rate_per_minute":    p.RatePerMinute,
		"context_window_k":   p.ContextWindowK,
		"reasoning_effort":   p.ReasoningEffort,
		"priority":           p.Priority,
		"pool_exclude":       p.PoolExclude,
		"thinking_type":      p.ThinkingType,
		"streaming":          p.Streaming,
		"max_tokens":         p.MaxTokens,
		"max_tokens_field":   p.MaxTokensField,
		"session_header_key": p.SessionHeaderKey,
		"retry":              p.Retry,
	}
}

// RedactNotificationChannel returns a secret-free snapshot map for a
// NotificationChannel.
func RedactNotificationChannel(ch *NotificationChannel, secretKeys []string) map[string]any {
	if ch == nil {
		return nil
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	var filter any
	if len(ch.Filter) > 0 {
		_ = json.Unmarshal(ch.Filter, &filter)
	}
	return map[string]any{
		"id":           ch.ID,
		"name":         ch.Name,
		"kind":         ch.Kind,
		"enabled":      ch.IsEnabled(),
		"mode":         ch.Mode,
		"config":       RedactConfigMap(cfg, secretKeys),
		"filter":       filter,
		"rate_per_min": ch.RatePerMin,
	}
}

// RedactInterceptRule returns a copy of r with secret patterns scrubbed from
// free-text fields while preserving non-secret regex syntax in Pattern.
func RedactInterceptRule(r InterceptRule) InterceptRule {
	red := redact.Default()
	r.Name = red.Redact(r.Name)
	r.Pattern = red.Redact(r.Pattern)
	r.Message = red.Redact(r.Message)
	r.RevocationReason = red.Redact(r.RevocationReason)
	return r
}

// RedactAssetInterceptRule returns a copy of r with secret patterns scrubbed
// from free-text fields.
func RedactAssetInterceptRule(r AssetInterceptRule) AssetInterceptRule {
	red := redact.Default()
	r.Pattern = red.Redact(r.Pattern)
	r.Note = red.Redact(r.Note)
	r.RevocationReason = red.Redact(r.RevocationReason)
	return r
}

func redactRuleSnapshot(v any) any {
	switch rule := v.(type) {
	case InterceptRule:
		return RedactInterceptRule(rule)
	case *InterceptRule:
		if rule == nil {
			return nil
		}
		redacted := RedactInterceptRule(*rule)
		return &redacted
	case AssetInterceptRule:
		return RedactAssetInterceptRule(rule)
	case *AssetInterceptRule:
		if rule == nil {
			return nil
		}
		redacted := RedactAssetInterceptRule(*rule)
		return &redacted
	default:
		return v
	}
}
