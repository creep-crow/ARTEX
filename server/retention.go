package server

import (
	"context"
	"log"
	"time"
)

func (s *Server) startRetentionPruner() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	go s.runRetentionPruner(s.ctx)
}

func (s *Server) notifyRetentionPruner() {
	if s == nil || s.retentionWake == nil {
		return
	}
	select {
	case s.retentionWake <- struct{}{}:
	default:
	}
}

func (s *Server) runRetentionPruner(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		s.pruneExpiredAuditRows(ctx)
		interval := time.Duration(s.m.RetentionPruneIntervalMinutes()) * time.Minute
		if interval <= 0 {
			interval = time.Duration(defaultRetentionPruneIntervalMinutes) * time.Minute
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.retentionWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *Server) pruneExpiredAuditRows(ctx context.Context) {
	policy, err := s.m.RetentionPolicyValidated()
	if err != nil {
		log.Printf("[retention] invalid retention policy, skipping prune: %v", err)
		return
	}
	if !policy.Enabled() {
		return
	}
	res, err := s.m.pg.PruneAuditRetention(ctx, policy, time.Now().UTC())
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[retention] prune error: %v", err)
		}
		return
	}
	if res.LLMRecordsDeleted > 0 || res.LLMUsageDeleted > 0 || res.ServerLogsDeleted > 0 {
		log.Printf("[retention] pruned llm_records=%d llm_usage=%d server_logs=%d",
			res.LLMRecordsDeleted, res.LLMUsageDeleted, res.ServerLogsDeleted)
	}
}
