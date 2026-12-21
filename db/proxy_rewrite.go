package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// ProxyRewriteRule is one persisted host/URL-scoped proxy match-and-replace rule.
// TaskID == nil indicates a global rule; TaskID != nil indicates a task-scoped rule.
type ProxyRewriteRule struct {
	ID           int64     `json:"id"`
	TaskID       *int64    `json:"task_id,omitempty"`
	Name         string    `json:"name"`
	Priority     int       `json:"priority"`
	Enabled      bool      `json:"enabled"`
	ScopeType    string    `json:"scope_type"`
	ScopePattern string    `json:"scope_pattern"`
	Methods      []string  `json:"methods"`
	Section      string    `json:"section"`
	Action       string    `json:"action"`
	MatchKey     string    `json:"match_key"`
	MatchMode    string    `json:"match_mode"`
	MatchPattern string    `json:"match_pattern"`
	ReplaceValue string    `json:"replace_value"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ProxyRewriteRuleInput is the writable payload for creating/updating a rule.
type ProxyRewriteRuleInput struct {
	Name         string   `json:"name"`
	Priority     int      `json:"priority"`
	Enabled      bool     `json:"enabled"`
	ScopeType    string   `json:"scope_type"`
	ScopePattern string   `json:"scope_pattern"`
	Methods      []string `json:"methods"`
	Section      string   `json:"section"`
	Action       string   `json:"action"`
	MatchKey     string   `json:"match_key"`
	MatchMode    string   `json:"match_mode"`
	MatchPattern string   `json:"match_pattern"`
	ReplaceValue string   `json:"replace_value"`
}

const proxyRewriteRuleCols = `id, task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value, created_at, updated_at`

func scanProxyRewriteRule(row interface{ Scan(...any) error }) (ProxyRewriteRule, error) {
	var (
		r          ProxyRewriteRule
		taskID     sql.NullInt64
		methodsRaw []byte
	)
	err := row.Scan(
		&r.ID, &taskID, &r.Name, &r.Priority, &r.Enabled,
		&r.ScopeType, &r.ScopePattern, &methodsRaw,
		&r.Section, &r.Action, &r.MatchKey, &r.MatchMode,
		&r.MatchPattern, &r.ReplaceValue, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return r, err
	}
	if taskID.Valid {
		id := taskID.Int64
		r.TaskID = &id
	}
	if len(methodsRaw) > 0 {
		_ = json.Unmarshal(methodsRaw, &r.Methods)
	}
	if r.Methods == nil {
		r.Methods = []string{}
	}
	return r, nil
}

func marshalRewriteMethods(methods []string) string {
	if len(methods) == 0 {
		return "[]"
	}
	b, err := json.Marshal(methods)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func normalizeRewriteMatchMode(mode string) string {
	if mode == "regex" {
		return "regex"
	}
	return "string"
}

// ListGlobalProxyRewriteRules returns all global rules ordered by priority ASC, id ASC.
func (d *DB) ListGlobalProxyRewriteRules() ([]ProxyRewriteRule, error) {
	rows, err := d.Query(`SELECT ` + proxyRewriteRuleCols + ` FROM proxy_rewrite_rules WHERE task_id IS NULL ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProxyRewriteRule
	for rows.Next() {
		r, err := scanProxyRewriteRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetGlobalProxyRewriteRule returns a single global rule by ID.
func (d *DB) GetGlobalProxyRewriteRule(id int64) (ProxyRewriteRule, error) {
	row := d.QueryRow(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE id=$1 AND task_id IS NULL`, id)
	return scanProxyRewriteRule(row)
}

// CreateGlobalProxyRewriteRule inserts a new global match-and-replace rule.
func (d *DB) CreateGlobalProxyRewriteRule(in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	row := d.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES (NULL, $1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12)
RETURNING `+proxyRewriteRuleCols,
		in.Name, in.Priority, in.Enabled, in.ScopeType, in.ScopePattern,
		marshalRewriteMethods(in.Methods), in.Section, in.Action,
		in.MatchKey, normalizeRewriteMatchMode(in.MatchMode), in.MatchPattern, in.ReplaceValue,
	)
	return scanProxyRewriteRule(row)
}

// UpdateGlobalProxyRewriteRule replaces editable fields of a global rule.
func (d *DB) UpdateGlobalProxyRewriteRule(id int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	row := d.QueryRow(`
UPDATE proxy_rewrite_rules
   SET name=$2, priority=$3, enabled=$4, scope_type=$5, scope_pattern=$6,
       methods=$7::jsonb, section=$8, action=$9, match_key=$10,
       match_mode=$11, match_pattern=$12, replace_value=$13
 WHERE id=$1 AND task_id IS NULL
RETURNING `+proxyRewriteRuleCols,
		id, in.Name, in.Priority, in.Enabled, in.ScopeType, in.ScopePattern,
		marshalRewriteMethods(in.Methods), in.Section, in.Action,
		in.MatchKey, normalizeRewriteMatchMode(in.MatchMode), in.MatchPattern, in.ReplaceValue,
	)
	return scanProxyRewriteRule(row)
}

// DeleteGlobalProxyRewriteRule removes a global rule. Returns false if not found.
func (d *DB) DeleteGlobalProxyRewriteRule(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM proxy_rewrite_rules WHERE id=$1 AND task_id IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ToggleGlobalProxyRewriteRule flips the enabled state of a global rule.
func (d *DB) ToggleGlobalProxyRewriteRule(id int64, enabled bool) (bool, error) {
	res, err := d.Exec(`UPDATE proxy_rewrite_rules SET enabled=$2 WHERE id=$1 AND task_id IS NULL`, id, enabled)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReorderGlobalProxyRewriteRules assigns deterministic priorities (10, 20, ...)
// matching the supplied ID order in a single transaction.
func (d *DB) ReorderGlobalProxyRewriteRules(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for idx, id := range ids {
		if _, err := tx.Exec(`UPDATE proxy_rewrite_rules SET priority=$2 WHERE id=$1 AND task_id IS NULL`, id, (idx+1)*10); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTaskProxyRewriteRules returns a task's rewrite rules ordered by priority ASC, id ASC.
func (d *DB) ListTaskProxyRewriteRules(taskID int64) ([]ProxyRewriteRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE task_id=$1 ORDER BY priority ASC, id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProxyRewriteRule
	for rows.Next() {
		r, err := scanProxyRewriteRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetTaskProxyRewriteRule returns a single task-scoped rule by task ID and rule ID.
func (d *DB) GetTaskProxyRewriteRule(taskID, ruleID int64) (ProxyRewriteRule, error) {
	row := d.QueryRow(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE id=$1 AND task_id=$2`, ruleID, taskID)
	return scanProxyRewriteRule(row)
}

// CreateTaskProxyRewriteRule inserts a rewrite rule scoped to a task.
func (d *DB) CreateTaskProxyRewriteRule(taskID int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	row := d.QueryRow(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13)
RETURNING `+proxyRewriteRuleCols,
		taskID, in.Name, in.Priority, in.Enabled, in.ScopeType, in.ScopePattern,
		marshalRewriteMethods(in.Methods), in.Section, in.Action,
		in.MatchKey, normalizeRewriteMatchMode(in.MatchMode), in.MatchPattern, in.ReplaceValue,
	)
	return scanProxyRewriteRule(row)
}

// UpdateTaskProxyRewriteRule replaces editable fields of a task's rewrite rule.
func (d *DB) UpdateTaskProxyRewriteRule(taskID, ruleID int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	row := d.QueryRow(`
UPDATE proxy_rewrite_rules
   SET name=$3, priority=$4, enabled=$5, scope_type=$6, scope_pattern=$7,
       methods=$8::jsonb, section=$9, action=$10, match_key=$11,
       match_mode=$12, match_pattern=$13, replace_value=$14
 WHERE id=$1 AND task_id=$2
RETURNING `+proxyRewriteRuleCols,
		ruleID, taskID, in.Name, in.Priority, in.Enabled, in.ScopeType, in.ScopePattern,
		marshalRewriteMethods(in.Methods), in.Section, in.Action,
		in.MatchKey, normalizeRewriteMatchMode(in.MatchMode), in.MatchPattern, in.ReplaceValue,
	)
	return scanProxyRewriteRule(row)
}

// DeleteTaskProxyRewriteRule removes a task's rewrite rule. Returns false if not found.
func (d *DB) DeleteTaskProxyRewriteRule(taskID, ruleID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM proxy_rewrite_rules WHERE id=$1 AND task_id=$2`, ruleID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ToggleTaskProxyRewriteRule flips the enabled state of a task's rewrite rule.
func (d *DB) ToggleTaskProxyRewriteRule(taskID, ruleID int64, enabled bool) (bool, error) {
	res, err := d.Exec(`UPDATE proxy_rewrite_rules SET enabled=$3 WHERE id=$1 AND task_id=$2`, ruleID, taskID, enabled)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReorderTaskProxyRewriteRules assigns deterministic priorities (10, 20, ...)
// for a task's rewrite rules in a single transaction.
func (d *DB) ReorderTaskProxyRewriteRules(taskID int64, ids []int64) error {
	if taskID <= 0 || len(ids) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for idx, id := range ids {
		if _, err := tx.Exec(`UPDATE proxy_rewrite_rules SET priority=$3 WHERE id=$1 AND task_id=$2`, id, taskID, (idx+1)*10); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListActiveProxyRewriteRules loads all enabled global rules plus enabled rules
// belonging to active (non-deleted, non-archived, non-paused, non-terminal) tasks,
// ordered deterministically by priority ASC, global-before-task, id ASC.
func (d *DB) ListActiveProxyRewriteRules() ([]ProxyRewriteRule, error) {
	rows, err := d.Query(`
SELECT r.id, r.task_id, r.name, r.priority, r.enabled,
       r.scope_type, r.scope_pattern, r.methods,
       r.section, r.action, r.match_key, r.match_mode,
       r.match_pattern, r.replace_value, r.created_at, r.updated_at
  FROM proxy_rewrite_rules r
  LEFT JOIN tasks t ON t.id = r.task_id
 WHERE r.enabled = true
   AND (
     r.task_id IS NULL
     OR (
       t.id IS NOT NULL
       AND t.deleted_at IS NULL
       AND t.archived_at IS NULL
       AND NOT t.paused
       AND t.status NOT IN ('done', 'failed', 'timeout')
     )
   )
 ORDER BY r.priority ASC, (r.task_id IS NOT NULL) ASC, r.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProxyRewriteRule
	for rows.Next() {
		r, err := scanProxyRewriteRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountActiveProxyRewriteRules counts enabled global + active-task rewrite rules.
func (d *DB) CountActiveProxyRewriteRules() (int, error) {
	var n int
	err := d.QueryRow(`
SELECT count(*)
  FROM proxy_rewrite_rules r
  LEFT JOIN tasks t ON t.id = r.task_id
 WHERE r.enabled = true
   AND (
     r.task_id IS NULL
     OR (
       t.id IS NOT NULL
       AND t.deleted_at IS NULL
       AND t.archived_at IS NULL
       AND NOT t.paused
       AND t.status NOT IN ('done', 'failed', 'timeout')
     )
   )`).Scan(&n)
	return n, err
}

// insertTaskProxyRewriteRules inserts task-level rewrite rules within the
// task-creation transaction (mirrors insertTaskInterceptRules).
func insertTaskProxyRewriteRules(tx *sql.Tx, taskID int64, rules []ProxyRewriteRuleInput) error {
	for i, r := range rules {
		prio := r.Priority
		if prio == 0 {
			prio = (i + 1) * 10
		}
		if _, err := tx.Exec(`
INSERT INTO proxy_rewrite_rules(task_id, name, priority, enabled, scope_type, scope_pattern, methods, section, action, match_key, match_mode, match_pattern, replace_value)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13)`,
			taskID, r.Name, prio, r.Enabled, r.ScopeType, r.ScopePattern,
			marshalRewriteMethods(r.Methods), r.Section, r.Action,
			r.MatchKey, normalizeRewriteMatchMode(r.MatchMode), r.MatchPattern, r.ReplaceValue,
		); err != nil {
			return fmt.Errorf("insert task rewrite rule %q: %w", r.Name, err)
		}
	}
	return nil
}
