package server

import (
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// pgGuardAuditStore adapts *db.DB to guard.AuditStore for one task.
type pgGuardAuditStore struct {
	pg     *pgdb.DB
	taskID int64
}

func newTaskGuard(pg *pgdb.DB, taskID int64, ic *intercept.Interceptor) *guard.Guard {
	var store guard.AuditStore
	if pg != nil && taskID > 0 {
		store = &pgGuardAuditStore{pg: pg, taskID: taskID}
	}
	redact := config.AuditRedactSecrets()
	return guard.NewWithOptions(guard.Options{
		Interceptor:   ic,
		Store:         store,
		MaxCommandLen: config.AuditMaxCommandLen(guard.DefaultMaxCommandLen),
		RedactSecrets: &redact,
	})
}

func (s *pgGuardAuditStore) AppendAudit(entry guard.AuditEntry) (int64, error) {
	return s.pg.InsertGuardAudit(s.taskID, entry.TS, entry.Tool, entry.Action, entry.Reason, entry.Command)
}

func (s *pgGuardAuditStore) IncrementAttribution(class string) error {
	return s.pg.IncrementGuardAttribution(s.taskID, class)
}

func (s *pgGuardAuditStore) ListAudit(limit int, beforeID int64) ([]guard.AuditEntry, bool, error) {
	rows, hasMore, err := s.pg.ListGuardAudit(s.taskID, limit, beforeID)
	if err != nil {
		return nil, false, err
	}
	out := make([]guard.AuditEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, guard.AuditEntry{
			ID:      r.ID,
			TS:      r.TS,
			Tool:    r.Tool,
			Action:  r.Action,
			Reason:  r.Reason,
			Command: r.Command,
		})
	}
	return out, hasMore, nil
}

func (s *pgGuardAuditStore) LoadAttributions() (map[string]int, error) {
	return s.pg.ListGuardAttributions(s.taskID)
}
