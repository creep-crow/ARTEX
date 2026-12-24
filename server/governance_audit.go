package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

func (s *Server) redactor() *redact.Redactor {
	if s != nil && s.m != nil {
		if r := s.m.LLMRedactor(); r != nil {
			return r
		}
	}
	return redact.Default()
}

func redactRawJSON(red *redact.Redactor, raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw
	}
	if red == nil {
		red = redact.Default()
	}
	var val any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return raw
	}
	redacted, changed := redactJSONValue(red, val)
	if !changed {
		return raw
	}
	out, err := json.Marshal(redacted)
	if err != nil {
		return raw
	}
	return json.RawMessage(out)
}

func redactJSONValue(red *redact.Redactor, v any) (any, bool) {
	switch typed := v.(type) {
	case string:
		out := red.Redact(typed)
		return out, out != typed
	case []any:
		changed := false
		for i, item := range typed {
			next, c := redactJSONValue(red, item)
			if c {
				typed[i] = next
				changed = true
			}
		}
		return typed, changed
	case map[string]any:
		changed := false
		for k, item := range typed {
			next, c := redactJSONValue(red, item)
			if c {
				typed[k] = next
				changed = true
			}
		}
		return typed, changed
	default:
		return v, false
	}
}

func (s *Server) auditInput(r *http.Request, bodyReason string) db.GovernanceAuditInput {
	var actorLabel, actorRole string
	if actor, ok := actorFromContext(r.Context()); ok {
		actorLabel = actor.Label()
		actorRole = actor.Role
	} else if tok, _, _ := s.extractToken(r); tok != "" {
		if actor, err := s.lookupActorByToken(tok); err == nil && actor != nil {
			actorLabel = actor.Label()
			actorRole = actor.Role
		}
	}
	if actorLabel == "" {
		actorLabel = "ARTEX"
	}
	if actorRole == "" {
		actorRole = db.RoleAdmin
	}
	reason := strings.TrimSpace(bodyReason)
	if reason == "" {
		reason = strings.TrimSpace(r.Header.Get("X-Audit-Reason"))
	}
	if reason == "" {
		reason = strings.TrimSpace(r.URL.Query().Get("reason"))
	}
	return db.GovernanceAuditInput{
		Actor:     actorLabel,
		ActorRole: actorRole,
		Reason:    reason,
	}
}

func decodeOptionalReason(r *http.Request) (string, error) {
	if r.Body == nil {
		return "", nil
	}
	var req struct {
		Reason string `json:"reason"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	if errors.Is(err, io.EOF) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(req.Reason), nil
}

func writeGovernanceErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrReasonRequired):
		writeErr(w, 400, "内置规则停用或撤销必须填写变更原因")
	case errors.Is(err, db.ErrRuleNotFound):
		writeErr(w, 404, "规则不存在")
	case errors.Is(err, db.ErrRuleRevoked):
		writeErr(w, 409, "规则已撤销，不能再次修改或撤销")
	default:
		writeErr(w, 500, err.Error())
	}
}

func parseAuditTimeParam(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return &t, nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return &t, nil
	}
	return nil, errors.New("时间参数需为 RFC3339 或 YYYY-MM-DD 格式")
}

func (s *Server) governancePolicyStatus() db.GovernancePolicyStatus {
	var mode string
	var ret db.RetentionPolicy
	if s != nil && s.m != nil {
		mode = s.m.ApprovalDecisionRevocationMode()
		ret = s.m.RetentionPolicy()
	}
	return db.BuildGovernancePolicyStatus(mode, ret)
}

// governanceGetPolicyStatus serves GET /api/governance/policy-status (read-only).
func (s *Server) governanceGetPolicyStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.governancePolicyStatus())
}

// governanceListAuditEvents serves GET /api/governance/audit-events (read-only).
func (s *Server) governanceListAuditEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	page, size := interceptPageParams(q)

	fromRaw := q.Get("from")
	if fromRaw == "" {
		fromRaw = q.Get("start_time")
	}
	toRaw := q.Get("to")
	if toRaw == "" {
		toRaw = q.Get("end_time")
	}
	toBeforeRaw := q.Get("to_before")

	fromTime, err := parseAuditTimeParam(fromRaw)
	if err != nil {
		writeErr(w, 400, "from: "+err.Error())
		return
	}
	toTime, err := parseAuditTimeParam(toRaw)
	if err != nil {
		writeErr(w, 400, "to: "+err.Error())
		return
	}
	toBeforeTime, err := parseAuditTimeParam(toBeforeRaw)
	if err != nil {
		writeErr(w, 400, "to_before: "+err.Error())
		return
	}
	// When caller passes a date-only `to` (YYYY-MM-DD), convert to a half-open
	// [from, nextDayStart) upper bound so microsecond TIMESTAMPTZ rounding never
	// leaks into the next day.
	if toTime != nil && len(strings.TrimSpace(toRaw)) == len("2006-01-02") {
		nextDay := toTime.AddDate(0, 0, 1)
		if toBeforeTime == nil || nextDay.Before(*toBeforeTime) {
			toBeforeTime = &nextDay
		}
		toTime = nil
	}

	filter := db.GovernanceAuditFilter{
		ResourceType: q.Get("resource_type"),
		ResourceID:   q.Get("resource_id"),
		Action:       q.Get("action"),
		Actor:        q.Get("actor"),
		From:         fromTime,
		To:           toTime,
		ToBefore:     toBeforeTime,
	}
	events, total, err := pg.ListGovernanceAuditEvents(r.Context(), page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []db.GovernanceAuditEvent{}
	}
	writeJSON(w, 200, map[string]any{
		"events":        events,
		"total":         total,
		"page":          page,
		"page_size":     size,
		"policy_status": s.governancePolicyStatus(),
	})
}
