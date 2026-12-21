package db

import (
	"context"
	"database/sql"
)

// GuardAuditEntry is one persisted Guard tool-call audit record from guard_audit_entries.
type GuardAuditEntry struct {
	ID      int64
	TaskID  int64
	TS      int64
	Tool    string
	Action  string
	Reason  string
	Command string
}

const defaultGuardAuditLimit = 200

// InsertGuardAudit appends a task-scoped audit entry and returns its assigned id.
func (d *DB) InsertGuardAudit(taskID, ts int64, tool, action, reason, command string) (int64, error) {
	var id int64
	err := d.QueryRowContext(context.Background(),
		`INSERT INTO guard_audit_entries(task_id, ts, tool, action, reason, command)
		 VALUES($1, $2, $3, $4, $5, $6)
		 RETURNING id`,
		taskID, ts, tool, action, reason, command,
	).Scan(&id)
	return id, err
}

// ListGuardAudit returns up to limit audit entries for taskID in chronological
// order (oldest-first, ascending id). When beforeID > 0, only rows with
// id < beforeID are returned so callers can page backward through history.
// hasMore reports whether older rows exist before the returned page.
func (d *DB) ListGuardAudit(taskID int64, limit int, beforeID int64) ([]GuardAuditEntry, bool, error) {
	if limit <= 0 {
		limit = defaultGuardAuditLimit
	}
	fetchLimit := limit + 1

	var (
		rows *sql.Rows
		err  error
	)
	if beforeID > 0 {
		rows, err = d.QueryContext(context.Background(),
			`SELECT id, task_id, ts, tool, action, reason, command
			   FROM guard_audit_entries
			  WHERE task_id = $1 AND id < $2
			  ORDER BY id DESC
			  LIMIT $3`,
			taskID, beforeID, fetchLimit,
		)
	} else {
		rows, err = d.QueryContext(context.Background(),
			`SELECT id, task_id, ts, tool, action, reason, command
			   FROM guard_audit_entries
			  WHERE task_id = $1
			  ORDER BY id DESC
			  LIMIT $2`,
			taskID, fetchLimit,
		)
	}
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	out := make([]GuardAuditEntry, 0, min(limit, 64))
	for rows.Next() {
		var e GuardAuditEntry
		if err := rows.Scan(&e.ID, &e.TaskID, &e.TS, &e.Tool, &e.Action, &e.Reason, &e.Command); err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}

	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}

	// Reverse to oldest-first (chronological) order.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, hasMore, nil
}

// IncrementGuardAttribution atomically increments the failure-attribution counter
// for (taskID, class).
func (d *DB) IncrementGuardAttribution(taskID int64, class string) error {
	_, err := d.ExecContext(context.Background(),
		`INSERT INTO guard_attributions(task_id, class, count, updated_at)
		 VALUES($1, $2, 1, now())
		 ON CONFLICT (task_id, class) DO UPDATE
		 SET count = guard_attributions.count + 1,
		     updated_at = now()`,
		taskID, class,
	)
	return err
}

// ListGuardAttributions returns all persisted attribution counts for taskID.
func (d *DB) ListGuardAttributions(taskID int64) (map[string]int, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT class, count
		   FROM guard_attributions
		  WHERE task_id = $1`,
		taskID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]int{}
	for rows.Next() {
		var (
			class string
			count int
		)
		if err := rows.Scan(&class, &count); err != nil {
			return nil, err
		}
		out[class] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
