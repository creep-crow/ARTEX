package db

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// AssetInterceptRule is one row of asset_intercept_rules — a global asset
// blocklist entry. Unlike intercept_rules (which matches tool name / input),
// these match the *target asset*: an exact/fuzzy domain·ip·url, or a CIDR range.
// This layer only stores rules; the matching/enforcement logic lives elsewhere.
type AssetInterceptRule struct {
	ID      int64  `json:"id"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"` // exact_domain|exact_ip|exact_url|fuzzy_domain|fuzzy_ip|fuzzy_url|cidr
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
	Builtin bool   `json:"builtin"`
	// Action 仅用于任务级规则：'block'=拦截 'allow'=允许(白名单)。
	// 全局规则(asset_intercept_rules)不带此列，恒为空，视为拦截。
	Action           string     `json:"action,omitempty"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokedBy        string     `json:"revoked_by,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

const assetInterceptRuleCols = `id, enabled, kind, pattern, note, builtin, status, revoked_at, revoked_by, revocation_reason, created_at, updated_at`

func scanAssetInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note, &r.Builtin,
		&r.Status, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListAssetInterceptRules returns all rules, built-ins first then newest first.
func (d *DB) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	rows, err := d.Query(`SELECT ` + assetInterceptRuleCols + ` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		r, err := scanAssetInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateAssetInterceptRule inserts a new user rule (builtin is always false here).
func (d *DB) CreateAssetInterceptRule(kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	return d.CreateAssetInterceptRuleAudited(context.Background(), kind, pattern, note, enabled, GovernanceAuditInput{})
}

// CreateAssetInterceptRuleAudited inserts a new global asset rule and records
// an audit event in the same SQL transaction.
func (d *DB) CreateAssetInterceptRuleAudited(ctx context.Context, kind, pattern, note string, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	rule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin, status)
VALUES ($1, $2, $3, $4, false, 'active')
RETURNING `+assetInterceptRuleCols,
		enabled, kind, pattern, note))
	if err != nil {
		return AssetInterceptRule{}, err
	}
	afterSnap, err := marshalSnapshot(rule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:  "asset_intercept_rule",
		ResourceID:    strconv.FormatInt(rule.ID, 10),
		Action:        "rule.created",
		Actor:         audit.Actor,
		ActorRole:     audit.ActorRole,
		Reason:        audit.Reason,
		AfterSnapshot: afterSnap,
	}); err != nil {
		return AssetInterceptRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AssetInterceptRule{}, err
	}
	return rule, nil
}

// UpdateAssetInterceptRule replaces the editable fields of an existing rule.
func (d *DB) UpdateAssetInterceptRule(id int64, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	return d.UpdateAssetInterceptRuleAudited(context.Background(), id, kind, pattern, note, enabled, GovernanceAuditInput{})
}

// UpdateAssetInterceptRuleAudited updates an active global asset rule and
// records an audit event atomically. Disabling a built-in rule requires an
// explicit non-empty reason.
func (d *DB) UpdateAssetInterceptRuleAudited(ctx context.Context, id int64, kind, pattern, note string, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}
	if beforeRule.Builtin && !enabled && strings.TrimSpace(in.Reason) == "" {
		return AssetInterceptRule{}, ErrReasonRequired
	}

	afterRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `
UPDATE asset_intercept_rules
   SET enabled=$2, kind=$3, pattern=$4, note=$5
WHERE id=$1
RETURNING `+assetInterceptRuleCols,
		id, enabled, kind, pattern, note))
	if err != nil {
		return AssetInterceptRule{}, err
	}
	beforeSnap, err := marshalSnapshot(beforeRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	afterSnap, err := marshalSnapshot(afterRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "asset_intercept_rule",
		ResourceID:     strconv.FormatInt(id, 10),
		Action:         "rule.updated",
		Actor:          in.Actor,
		ActorRole:      in.ActorRole,
		Reason:         in.Reason,
		BeforeSnapshot: beforeSnap,
		AfterSnapshot:  afterSnap,
	}); err != nil {
		return AssetInterceptRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AssetInterceptRule{}, err
	}
	return afterRule, nil
}

// DeleteAssetInterceptRule soft-deletes (revokes) a rule instead of hard-deleting it.
// Built-in rules are never permanently deleted.
func (d *DB) DeleteAssetInterceptRule(id int64) error {
	_, err := d.RevokeAssetInterceptRuleAudited(context.Background(), id, GovernanceAuditInput{Reason: "revoked"})
	return err
}

// RevokeAssetInterceptRuleAudited transitions an active global asset rule to
// revoked state (leaving the row intact) and writes a rule.revoked audit event
// atomically. Built-in rules require an explicit non-empty reason.
func (d *DB) RevokeAssetInterceptRuleAudited(ctx context.Context, id int64, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}
	if beforeRule.Builtin && strings.TrimSpace(in.Reason) == "" {
		return AssetInterceptRule{}, ErrReasonRequired
	}

	afterRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `
UPDATE asset_intercept_rules
   SET status='revoked', enabled=false, revoked_at=NOW(), revoked_by=$2, revocation_reason=$3
WHERE id=$1
RETURNING `+assetInterceptRuleCols, id, in.Actor, in.Reason))
	if err != nil {
		return AssetInterceptRule{}, err
	}
	beforeSnap, err := marshalSnapshot(beforeRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	afterSnap, err := marshalSnapshot(afterRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "asset_intercept_rule",
		ResourceID:     strconv.FormatInt(id, 10),
		Action:         "rule.revoked",
		Actor:          in.Actor,
		ActorRole:      in.ActorRole,
		Reason:         in.Reason,
		BeforeSnapshot: beforeSnap,
		AfterSnapshot:  afterSnap,
	}); err != nil {
		return AssetInterceptRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AssetInterceptRule{}, err
	}
	return afterRule, nil
}

// ToggleAssetInterceptRule flips the enabled state of a rule.
func (d *DB) ToggleAssetInterceptRule(id int64, enabled bool) error {
	_, err := d.ToggleAssetInterceptRuleAudited(context.Background(), id, enabled, GovernanceAuditInput{})
	return err
}

// ToggleAssetInterceptRuleAudited flips enabled on an active global asset rule
// and writes an audit event atomically. Disabling a built-in rule requires an
// explicit non-empty reason.
func (d *DB) ToggleAssetInterceptRuleAudited(ctx context.Context, id int64, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}
	if beforeRule.Builtin && !enabled && strings.TrimSpace(in.Reason) == "" {
		return AssetInterceptRule{}, ErrReasonRequired
	}

	afterRule, err := scanAssetInterceptRule(tx.QueryRowContext(ctx, `
UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1
RETURNING `+assetInterceptRuleCols, id, enabled))
	if err != nil {
		return AssetInterceptRule{}, err
	}
	beforeSnap, err := marshalSnapshot(beforeRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	afterSnap, err := marshalSnapshot(afterRule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if _, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "asset_intercept_rule",
		ResourceID:     strconv.FormatInt(id, 10),
		Action:         "rule.toggled",
		Actor:          in.Actor,
		ActorRole:      in.ActorRole,
		Reason:         in.Reason,
		BeforeSnapshot: beforeSnap,
		AfterSnapshot:  afterSnap,
	}); err != nil {
		return AssetInterceptRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AssetInterceptRule{}, err
	}
	return afterRule, nil
}
