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
	MatchPattern string    `json:"-"`
	ReplaceValue string    `json:"-"`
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

func (d *DB) listProxyRewriteRules(taskID *int64) ([]ProxyRewriteRule, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if taskID == nil {
		rows, err = d.Query(`SELECT ` + proxyRewriteRuleCols + ` FROM proxy_rewrite_rules WHERE task_id IS NULL ORDER BY priority ASC, id ASC`)
	} else {
		rows, err = d.Query(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE task_id=$1 ORDER BY priority ASC, id ASC`, *taskID)
	}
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

func (d *DB) getProxyRewriteRule(taskID *int64, ruleID int64) (ProxyRewriteRule, error) {
	if taskID == nil {
		row := d.QueryRow(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE id=$1 AND task_id IS NULL`, ruleID)
		return scanProxyRewriteRule(row)
	}
	row := d.QueryRow(`SELECT `+proxyRewriteRuleCols+` FROM proxy_rewrite_rules WHERE id=$1 AND task_id=$2`, ruleID, *taskID)
	return scanProxyRewriteRule(row)
}

func (d *DB) createProxyRewriteRule(taskID *int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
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

func (d *DB) updateProxyRewriteRule(taskID *int64, ruleID int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	args := []any{
		ruleID, in.Name, in.Priority, in.Enabled, in.ScopeType, in.ScopePattern,
		marshalRewriteMethods(in.Methods), in.Section, in.Action,
		in.MatchKey, normalizeRewriteMatchMode(in.MatchMode), in.MatchPattern, in.ReplaceValue,
	}
	where := `id=$1 AND task_id IS NULL`
	if taskID != nil {
		where = `id=$1 AND task_id=$14`
		args = append(args, *taskID)
	}
	row := d.QueryRow(`
UPDATE proxy_rewrite_rules
   SET name=$2, priority=$3, enabled=$4, scope_type=$5, scope_pattern=$6,
       methods=$7::jsonb, section=$8, action=$9, match_key=$10,
       match_mode=$11, match_pattern=$12, replace_value=$13
 WHERE `+where+`
RETURNING `+proxyRewriteRuleCols, args...)
	return scanProxyRewriteRule(row)
}

func (d *DB) deleteProxyRewriteRule(taskID *int64, ruleID int64) (bool, error) {
	var (
		res sql.Result
		err error
	)
	if taskID == nil {
		res, err = d.Exec(`DELETE FROM proxy_rewrite_rules WHERE id=$1 AND task_id IS NULL`, ruleID)
	} else {
		res, err = d.Exec(`DELETE FROM proxy_rewrite_rules WHERE id=$1 AND task_id=$2`, ruleID, *taskID)
	}
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) toggleProxyRewriteRule(taskID *int64, ruleID int64, enabled bool) (bool, error) {
	var (
		res sql.Result
		err error
	)
	if taskID == nil {
		res, err = d.Exec(`UPDATE proxy_rewrite_rules SET enabled=$2 WHERE id=$1 AND task_id IS NULL`, ruleID, enabled)
	} else {
		res, err = d.Exec(`UPDATE proxy_rewrite_rules SET enabled=$3 WHERE id=$1 AND task_id=$2`, ruleID, *taskID, enabled)
	}
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) reorderProxyRewriteRules(taskID *int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for idx, id := range ids {
		prio := (idx + 1) * 10
		var execErr error
		if taskID == nil {
			_, execErr = tx.Exec(`UPDATE proxy_rewrite_rules SET priority=$2 WHERE id=$1 AND task_id IS NULL`, id, prio)
		} else {
			_, execErr = tx.Exec(`UPDATE proxy_rewrite_rules SET priority=$3 WHERE id=$1 AND task_id=$2`, id, *taskID, prio)
		}
		if execErr != nil {
			return execErr
		}
	}
	return tx.Commit()
}

// ListGlobalProxyRewriteRules returns all global rules ordered by priority ASC, id ASC.
func (d *DB) ListGlobalProxyRewriteRules() ([]ProxyRewriteRule, error) {
	return d.listProxyRewriteRules(nil)
}

// GetGlobalProxyRewriteRule returns a single global rule by ID.
func (d *DB) GetGlobalProxyRewriteRule(id int64) (ProxyRewriteRule, error) {
	return d.getProxyRewriteRule(nil, id)
}

// CreateGlobalProxyRewriteRule inserts a new global match-and-replace rule.
func (d *DB) CreateGlobalProxyRewriteRule(in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	return d.createProxyRewriteRule(nil, in)
}

// UpdateGlobalProxyRewriteRule replaces editable fields of a global rule.
func (d *DB) UpdateGlobalProxyRewriteRule(id int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	return d.updateProxyRewriteRule(nil, id, in)
}

// DeleteGlobalProxyRewriteRule removes a global rule. Returns false if not found.
func (d *DB) DeleteGlobalProxyRewriteRule(id int64) (bool, error) {
	return d.deleteProxyRewriteRule(nil, id)
}

// ToggleGlobalProxyRewriteRule flips the enabled state of a global rule.
func (d *DB) ToggleGlobalProxyRewriteRule(id int64, enabled bool) (bool, error) {
	return d.toggleProxyRewriteRule(nil, id, enabled)
}

// ReorderGlobalProxyRewriteRules assigns deterministic priorities (10, 20, ...)
// matching the supplied ID order in a single transaction.
func (d *DB) ReorderGlobalProxyRewriteRules(ids []int64) error {
	return d.reorderProxyRewriteRules(nil, ids)
}

// ListTaskProxyRewriteRules returns a task's rewrite rules ordered by priority ASC, id ASC.
func (d *DB) ListTaskProxyRewriteRules(taskID int64) ([]ProxyRewriteRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	return d.listProxyRewriteRules(&taskID)
}

// GetTaskProxyRewriteRule returns a single task-scoped rule by task ID and rule ID.
func (d *DB) GetTaskProxyRewriteRule(taskID, ruleID int64) (ProxyRewriteRule, error) {
	if taskID <= 0 {
		return ProxyRewriteRule{}, sql.ErrNoRows
	}
	return d.getProxyRewriteRule(&taskID, ruleID)
}

// CreateTaskProxyRewriteRule inserts a rewrite rule scoped to a task.
func (d *DB) CreateTaskProxyRewriteRule(taskID int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	return d.createProxyRewriteRule(&taskID, in)
}

// UpdateTaskProxyRewriteRule replaces editable fields of a task's rewrite rule.
func (d *DB) UpdateTaskProxyRewriteRule(taskID, ruleID int64, in ProxyRewriteRuleInput) (ProxyRewriteRule, error) {
	return d.updateProxyRewriteRule(&taskID, ruleID, in)
}

// DeleteTaskProxyRewriteRule removes a task's rewrite rule. Returns false if not found.
func (d *DB) DeleteTaskProxyRewriteRule(taskID, ruleID int64) (bool, error) {
	return d.deleteProxyRewriteRule(&taskID, ruleID)
}

// ToggleTaskProxyRewriteRule flips the enabled state of a task's rewrite rule.
func (d *DB) ToggleTaskProxyRewriteRule(taskID, ruleID int64, enabled bool) (bool, error) {
	return d.toggleProxyRewriteRule(&taskID, ruleID, enabled)
}

// ReorderTaskProxyRewriteRules assigns deterministic priorities (10, 20, ...)
// for a task's rewrite rules in a single transaction.
func (d *DB) ReorderTaskProxyRewriteRules(taskID int64, ids []int64) error {
	if taskID <= 0 {
		return nil
	}
	return d.reorderProxyRewriteRules(&taskID, ids)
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
