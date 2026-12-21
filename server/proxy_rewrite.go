package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// proxyRewriteRuleReq is the API request body for creating/updating a global or
// task-scoped proxy match-and-replace rule.
type proxyRewriteRuleReq struct {
	Name         string   `json:"name"`
	Priority     int      `json:"priority"`
	Enabled      *bool    `json:"enabled,omitempty"`
	ScopeType    string   `json:"scope_type"`
	ScopePattern string   `json:"scope_pattern"`
	Methods      []string `json:"methods,omitempty"`
	Section      string   `json:"section"`
	Action       string   `json:"action"`
	MatchKey     string   `json:"match_key"`
	MatchMode    string   `json:"match_mode"`
	MatchPattern string   `json:"match_pattern"`
	ReplaceValue string   `json:"replace_value"`
}

func validateProxyRewriteRuleReq(req *proxyRewriteRuleReq) (db.ProxyRewriteRuleInput, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	r := traffic.RewriteRule{
		Name:         req.Name,
		Priority:     req.Priority,
		Enabled:      enabled,
		ScopeType:    req.ScopeType,
		ScopePattern: req.ScopePattern,
		Methods:      req.Methods,
		Section:      req.Section,
		Action:       req.Action,
		MatchKey:     req.MatchKey,
		MatchMode:    req.MatchMode,
		MatchPattern: req.MatchPattern,
		ReplaceValue: req.ReplaceValue,
	}
	if err := traffic.ValidateRewriteRule(&r); err != nil {
		return db.ProxyRewriteRuleInput{}, err
	}
	if r.Name == "" {
		r.Name = defaultRewriteRuleName(r)
	}
	if r.Priority <= 0 {
		r.Priority = 100
	}
	return db.ProxyRewriteRuleInput{
		Name:         r.Name,
		Priority:     r.Priority,
		Enabled:      r.Enabled,
		ScopeType:    r.ScopeType,
		ScopePattern: r.ScopePattern,
		Methods:      r.Methods,
		Section:      r.Section,
		Action:       r.Action,
		MatchKey:     r.MatchKey,
		MatchMode:    r.MatchMode,
		MatchPattern: r.MatchPattern,
		ReplaceValue: r.ReplaceValue,
	}, nil
}

func defaultRewriteRuleName(r traffic.RewriteRule) string {
	target := strings.TrimSpace(r.MatchKey)
	if target == "" {
		target = strings.TrimSpace(r.MatchPattern)
	}
	if target == "" {
		target = r.Section
	}
	return r.ScopePattern + " · " + target
}

func buildTaskRewriteRules(reqs []proxyRewriteRuleReq) ([]db.ProxyRewriteRuleInput, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	out := make([]db.ProxyRewriteRuleInput, 0, len(reqs))
	for i := range reqs {
		rq := reqs[i]
		in, err := validateProxyRewriteRuleReq(&rq)
		if err != nil {
			return nil, err
		}
		if reqs[i].Priority <= 0 {
			in.Priority = (i + 1) * 10
		}
		out = append(out, in)
	}
	return out, nil
}

func dbRewriteRuleToTraffic(r db.ProxyRewriteRule) traffic.RewriteRule {
	return traffic.RewriteRule{
		ID:           r.ID,
		TaskID:       r.TaskID,
		Name:         r.Name,
		Priority:     r.Priority,
		Enabled:      r.Enabled,
		ScopeType:    r.ScopeType,
		ScopePattern: r.ScopePattern,
		Methods:      r.Methods,
		Section:      r.Section,
		Action:       r.Action,
		MatchKey:     r.MatchKey,
		MatchMode:    r.MatchMode,
		MatchPattern: r.MatchPattern,
		ReplaceValue: r.ReplaceValue,
	}
}

func (s *Server) createRewriteRule(w http.ResponseWriter, r *http.Request, taskID *int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var rule db.ProxyRewriteRule
	if taskID == nil {
		rule, err = pg.CreateGlobalProxyRewriteRule(in)
	} else {
		rule, err = pg.CreateTaskProxyRewriteRule(*taskID, in)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则已保存但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) updateRewriteRule(w http.ResponseWriter, r *http.Request, taskID *int64, ruleID int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var rule db.ProxyRewriteRule
	if taskID == nil {
		rule, err = pg.UpdateGlobalProxyRewriteRule(ruleID, in)
	} else {
		rule, err = pg.UpdateTaskProxyRewriteRule(*taskID, ruleID, in)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则已更新但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) deleteRewriteRule(w http.ResponseWriter, r *http.Request, taskID *int64, ruleID int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var (
		deleted bool
		err     error
	)
	if taskID == nil {
		deleted, err = pg.DeleteGlobalProxyRewriteRule(ruleID)
	} else {
		deleted, err = pg.DeleteTaskProxyRewriteRule(*taskID, ruleID)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "rule not found")
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则已删除但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) toggleRewriteRule(w http.ResponseWriter, r *http.Request, taskID *int64, ruleID int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var (
		updated bool
		err     error
	)
	if taskID == nil {
		updated, err = pg.ToggleGlobalProxyRewriteRule(ruleID, req.Enabled)
	} else {
		updated, err = pg.ToggleTaskProxyRewriteRule(*taskID, ruleID, req.Enabled)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !updated {
		writeErr(w, 404, "rule not found")
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则状态已更新但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (s *Server) reorderRewriteRules(w http.ResponseWriter, r *http.Request, taskID *int64) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var err error
	if taskID == nil {
		err = pg.ReorderGlobalProxyRewriteRules(req.IDs)
	} else {
		err = pg.ReorderTaskProxyRewriteRules(*taskID, req.IDs)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "排序已保存但重载代理失败："+err.Error())
		return
	}
	var rules []db.ProxyRewriteRule
	if taskID == nil {
		rules, err = pg.ListGlobalProxyRewriteRules()
	} else {
		rules, err = pg.ListTaskProxyRewriteRules(*taskID)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.ProxyRewriteRule{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "rules": rules})
}

// ---- Global Match & Replace Rules (/api/traffic/rewrite-rules) ----

func (s *Server) trafficListRewriteRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListGlobalProxyRewriteRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.ProxyRewriteRule{}
	}
	activeCount, _ := pg.CountActiveProxyRewriteRules()
	writeJSON(w, 200, map[string]any{
		"rules":                rules,
		"traffic_capture":      s.m.TrafficEnabled(),
		"active_rewrite_rules": activeCount,
	})
}

func (s *Server) trafficCreateRewriteRule(w http.ResponseWriter, r *http.Request) {
	s.createRewriteRule(w, r, nil)
}

func (s *Server) trafficUpdateRewriteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.updateRewriteRule(w, r, nil, id)
}

func (s *Server) trafficDeleteRewriteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.deleteRewriteRule(w, r, nil, id)
}

func (s *Server) trafficToggleRewriteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.toggleRewriteRule(w, r, nil, id)
}

func (s *Server) trafficReorderRewriteRules(w http.ResponseWriter, r *http.Request) {
	s.reorderRewriteRules(w, r, nil)
}

// ---- Task-Scoped Match & Replace Rules (/api/tasks/{id}/rewrite-rules) ----

func (s *Server) taskListRewriteRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	rules, err := pg.ListTaskProxyRewriteRules(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.ProxyRewriteRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) taskCreateRewriteRule(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	s.createRewriteRule(w, r, &taskID)
}

func (s *Server) taskUpdateRewriteRule(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	ruleID, ok := pathInt(r, "rid")
	if !ok || ruleID <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.updateRewriteRule(w, r, &taskID, ruleID)
}

func (s *Server) taskDeleteRewriteRule(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	ruleID, ok := pathInt(r, "rid")
	if !ok || ruleID <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.deleteRewriteRule(w, r, &taskID, ruleID)
}

func (s *Server) taskToggleRewriteRule(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	ruleID, ok := pathInt(r, "rid")
	if !ok || ruleID <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	s.toggleRewriteRule(w, r, &taskID, ruleID)
}

func (s *Server) taskReorderRewriteRules(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	s.reorderRewriteRules(w, r, &taskID)
}
