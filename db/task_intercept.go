package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// TaskInterceptRuleInput is one task-level rule supplied at task creation.
// Action: 'block'=拦截 'allow'=允许(白名单)；空视为 'block'。
type TaskInterceptRuleInput struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

const taskInterceptRuleCols = `id, enabled, action, kind, pattern, note, status, revoked_at, revoked_by, revocation_reason, created_at, updated_at`

func scanTaskInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Action, &r.Kind, &r.Pattern, &r.Note,
		&r.Status, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListTaskInterceptRules returns a task's rules (both block and allow) as
// AssetInterceptRule (Builtin always false; Action carries block/allow). taskID
// <= 0 returns nothing.
func (s *AssetStore) ListTaskInterceptRules(taskID int64) ([]AssetInterceptRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		r, err := scanTaskInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskInterceptRulesSplit loads a task's rules and splits them into block and
// allow sets, for the enforcement gate.
func (s *AssetStore) TaskInterceptRulesSplit(taskID int64) (block, allow []AssetInterceptRule, err error) {
	rules, err := s.ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rules {
		if r.Status == RuleStatusRevoked {
			continue
		}
		if r.Action == "allow" {
			allow = append(allow, r)
		} else {
			block = append(block, r)
		}
	}
	return block, allow, nil
}

func normalizeRuleAction(action string) string {
	if action == "allow" {
		return "allow"
	}
	return "block"
}

func taskRuleResourceID(taskID, ruleID int64) string {
	return fmt.Sprintf("task:%d:rule:%d", taskID, ruleID)
}

// CreateTaskInterceptRule inserts a rule under a task.
func (s *AssetStore) CreateTaskInterceptRule(taskID int64, action, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	return s.CreateTaskInterceptRuleAudited(context.Background(), taskID, action, kind, pattern, note, enabled, GovernanceAuditInput{})
}

// CreateTaskInterceptRuleAudited inserts a task-level rule and writes an audit
// event atomically in one transaction.
func (s *AssetStore) CreateTaskInterceptRuleAudited(ctx context.Context, taskID int64, action, kind, pattern, note string, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	rule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note, status)
VALUES ($1,$2,$3,$4,$5,$6,'active')
RETURNING `+taskInterceptRuleCols,
		taskID, enabled, normalizeRuleAction(action), kind, pattern, note))
	if err != nil {
		return AssetInterceptRule{}, err
	}
	afterSnap, err := marshalSnapshot(rule)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if _, err := s.db.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:  "task_intercept_rule",
		ResourceID:    taskRuleResourceID(taskID, rule.ID),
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

// UpdateTaskInterceptRule replaces the editable fields of a task's rule (scoped
// by task_id so a rule can only be edited through its owning task).
func (s *AssetStore) UpdateTaskInterceptRule(taskID, ruleID int64, action, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	return s.UpdateTaskInterceptRuleAudited(context.Background(), taskID, ruleID, action, kind, pattern, note, enabled, GovernanceAuditInput{})
}

// UpdateTaskInterceptRuleAudited updates an active task-level rule and records
// an audit event atomically.
func (s *AssetStore) UpdateTaskInterceptRuleAudited(ctx context.Context, taskID, ruleID int64, action, kind, pattern, note string, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2 FOR UPDATE`, ruleID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}

	afterRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `
UPDATE task_intercept_rules
   SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7
WHERE id=$1 AND task_id=$2
RETURNING `+taskInterceptRuleCols,
		ruleID, taskID, enabled, normalizeRuleAction(action), kind, pattern, note))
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
	if _, err := s.db.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "task_intercept_rule",
		ResourceID:     taskRuleResourceID(taskID, ruleID),
		Action:         "rule.updated",
		Actor:          audit.Actor,
		ActorRole:      audit.ActorRole,
		Reason:         audit.Reason,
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

// DeleteTaskInterceptRule soft-deletes (revokes) a task's rule. Returns false if not found.
func (s *AssetStore) DeleteTaskInterceptRule(taskID, ruleID int64) (bool, error) {
	_, err := s.RevokeTaskInterceptRuleAudited(context.Background(), taskID, ruleID, GovernanceAuditInput{Reason: "revoked"})
	if errors.Is(err, ErrRuleNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RevokeTaskInterceptRuleAudited transitions an active task-level rule to
// revoked state and records a rule.revoked audit event atomically.
func (s *AssetStore) RevokeTaskInterceptRuleAudited(ctx context.Context, taskID, ruleID int64, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	in := normalizeAuditInput(audit)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2 FOR UPDATE`, ruleID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}

	afterRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `
UPDATE task_intercept_rules
   SET status='revoked', enabled=false, revoked_at=NOW(), revoked_by=$3, revocation_reason=$4
WHERE id=$1 AND task_id=$2
RETURNING `+taskInterceptRuleCols, ruleID, taskID, in.Actor, in.Reason))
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
	if _, err := s.db.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "task_intercept_rule",
		ResourceID:     taskRuleResourceID(taskID, ruleID),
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

// ToggleTaskInterceptRule flips the enabled state of a task's rule.
func (s *AssetStore) ToggleTaskInterceptRule(taskID, ruleID int64, enabled bool) error {
	_, err := s.ToggleTaskInterceptRuleAudited(context.Background(), taskID, ruleID, enabled, GovernanceAuditInput{})
	return err
}

// ToggleTaskInterceptRuleAudited flips enabled on an active task-level rule and
// records an audit event atomically.
func (s *AssetStore) ToggleTaskInterceptRuleAudited(ctx context.Context, taskID, ruleID int64, enabled bool, audit GovernanceAuditInput) (AssetInterceptRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	beforeRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2 FOR UPDATE`, ruleID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return AssetInterceptRule{}, ErrRuleNotFound
	}
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if beforeRule.Status == RuleStatusRevoked {
		return AssetInterceptRule{}, ErrRuleRevoked
	}

	afterRule, err := scanTaskInterceptRule(tx.QueryRowContext(ctx, `
UPDATE task_intercept_rules SET enabled=$3 WHERE id=$1 AND task_id=$2
RETURNING `+taskInterceptRuleCols, ruleID, taskID, enabled))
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
	if _, err := s.db.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		ResourceType:   "task_intercept_rule",
		ResourceID:     taskRuleResourceID(taskID, ruleID),
		Action:         "rule.toggled",
		Actor:          audit.Actor,
		ActorRole:      audit.ActorRole,
		Reason:         audit.Reason,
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

// insertTaskInterceptRules inserts task-level rules within the task-creation
// transaction (mirrors insertTaskCompanies).
func insertTaskInterceptRules(tx *sql.Tx, taskID int64, rules []TaskInterceptRuleInput) error {
	for _, r := range rules {
		if _, err := tx.Exec(`
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES ($1,$2,$3,$4,$5,$6)`, taskID, r.Enabled, normalizeRuleAction(r.Action), r.Kind, r.Pattern, r.Note); err != nil {
			return fmt.Errorf("insert task intercept rule %q: %w", r.Pattern, err)
		}
	}
	return nil
}
