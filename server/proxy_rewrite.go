package server

import (
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const maskedSecretPlaceholder = "••••••••"

var (
	sensitiveRewriteKeyRe    = regexp.MustCompile(`(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$`)
	sensitiveRewriteSubstrRe = regexp.MustCompile(`(?i)(token|secret|apikey|api_key|api-key|auth|cookie|password|passwd|session|credential)`)
)

// proxyRewriteRuleReq is the API request body for creating/updating a global or
// task-scoped proxy match-and-replace rule. MatchPattern and ReplaceValue are
// pointers so PUT updates can omit untouched secret fields to preserve stored
// credentials without round-tripping plaintext through the browser.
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
	MatchPattern *string  `json:"match_pattern,omitempty"`
	ReplaceValue *string  `json:"replace_value,omitempty"`
}

// proxyRewriteRuleResp is the redacted API representation of a rewrite rule.
// Sensitive rules omit plaintext match_pattern/replace_value in normal list and
// mutation responses; callers must invoke the explicit reveal endpoint on demand.
type proxyRewriteRuleResp struct {
	ID              int64     `json:"id"`
	TaskID          *int64    `json:"task_id,omitempty"`
	Name            string    `json:"name"`
	Priority        int       `json:"priority"`
	Enabled         bool      `json:"enabled"`
	ScopeType       string    `json:"scope_type"`
	ScopePattern    string    `json:"scope_pattern"`
	Methods         []string  `json:"methods"`
	Section         string    `json:"section"`
	Action          string    `json:"action"`
	MatchKey        string    `json:"match_key"`
	MatchMode       string    `json:"match_mode"`
	MatchPattern    string    `json:"match_pattern"`
	ReplaceValue    string    `json:"replace_value"`
	Sensitive       bool      `json:"sensitive"`
	HasMatchPattern bool      `json:"has_match_pattern"`
	HasReplaceValue bool      `json:"has_replace_value"`
	MaskedSummary   string    `json:"masked_summary,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func isSensitiveRewriteKey(section, key string) bool {
	if section != traffic.SectionRequestHeader &&
		section != traffic.SectionResponseHeader &&
		section != traffic.SectionRequestQuery {
		return false
	}
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	return sensitiveRewriteKeyRe.MatchString(trimmed) || sensitiveRewriteSubstrRe.MatchString(trimmed)
}

func sanitizeProxyRewriteRuleForRead(r db.ProxyRewriteRule) db.ProxyRewriteRule {
	isBody := r.Section == traffic.SectionRequestBody || r.Section == traffic.SectionResponseBody
	if isBody {
		r.MatchKey = ""
	}
	if r.Action == traffic.ActionRemove {
		r.ReplaceValue = ""
		if !isBody {
			r.MatchPattern = ""
			r.MatchMode = traffic.MatchModeString
		}
	} else if r.Action == traffic.ActionSet || r.Action == traffic.ActionAdd {
		r.MatchPattern = ""
		r.MatchMode = traffic.MatchModeString
	}
	return r
}

func isSensitiveRewriteRule(r db.ProxyRewriteRule) bool {
	r = sanitizeProxyRewriteRuleForRead(r)
	if r.Action == traffic.ActionRemove {
		return false
	}
	if !isSensitiveRewriteKey(r.Section, r.MatchKey) {
		return false
	}
	return r.ReplaceValue != "" || r.MatchPattern != ""
}

func formatMaskedRewriteSummary(r db.ProxyRewriteRule) string {
	val := ""
	if r.ReplaceValue != "" {
		val = maskedSecretPlaceholder
	}
	oldPart := "*"
	if r.MatchPattern != "" {
		oldPart = maskedSecretPlaceholder
	}
	switch r.Section {
	case traffic.SectionRequestHeader, traffic.SectionResponseHeader:
		if r.Action == traffic.ActionReplace {
			target := ""
			if r.MatchKey != "" {
				target = r.MatchKey + ": "
			}
			return target + oldPart + " → " + val
		}
		return r.MatchKey + ": " + val
	case traffic.SectionRequestQuery:
		if r.Action == traffic.ActionReplace {
			target := ""
			if r.MatchKey != "" {
				target = r.MatchKey + ": "
			}
			return target + oldPart + " → " + val
		}
		return r.MatchKey + "=" + val
	default:
		return val
	}
}

func redactProxyRewriteRule(r db.ProxyRewriteRule) proxyRewriteRuleResp {
	r = sanitizeProxyRewriteRuleForRead(r)
	methods := r.Methods
	if methods == nil {
		methods = []string{}
	}
	sensitive := isSensitiveRewriteRule(r)
	resp := proxyRewriteRuleResp{
		ID:              r.ID,
		TaskID:          r.TaskID,
		Name:            r.Name,
		Priority:        r.Priority,
		Enabled:         r.Enabled,
		ScopeType:       r.ScopeType,
		ScopePattern:    r.ScopePattern,
		Methods:         methods,
		Section:         r.Section,
		Action:          r.Action,
		MatchKey:        r.MatchKey,
		MatchMode:       r.MatchMode,
		MatchPattern:    r.MatchPattern,
		ReplaceValue:    r.ReplaceValue,
		Sensitive:       sensitive,
		HasMatchPattern: r.MatchPattern != "",
		HasReplaceValue: r.ReplaceValue != "",
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
	}
	if sensitive {
		resp.MatchPattern = ""
		resp.ReplaceValue = ""
		resp.MaskedSummary = formatMaskedRewriteSummary(r)
	}
	return resp
}

func redactProxyRewriteRules(rules []db.ProxyRewriteRule) []proxyRewriteRuleResp {
	out := make([]proxyRewriteRuleResp, 0, len(rules))
	for _, r := range rules {
		out = append(out, redactProxyRewriteRule(r))
	}
	return out
}

func validateProxyRewriteRuleReq(req *proxyRewriteRuleReq, existing *db.ProxyRewriteRule) (db.ProxyRewriteRuleInput, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	section := strings.TrimSpace(req.Section)
	action := strings.TrimSpace(req.Action)
	matchKey := strings.TrimSpace(req.MatchKey)
	isBody := section == traffic.SectionRequestBody || section == traffic.SectionResponseBody
	usesMatchPattern := action == traffic.ActionReplace || (isBody && action == traffic.ActionRemove)
	usesReplaceValue := action != traffic.ActionRemove

	var sanitizedExisting db.ProxyRewriteRule
	canPreserveExisting := false
	if existing != nil {
		sanitizedExisting = sanitizeProxyRewriteRuleForRead(*existing)
		sameSection := section == existing.Section
		downgradedFromSensitive := isSensitiveRewriteKey(existing.Section, existing.MatchKey) &&
			!isSensitiveRewriteKey(section, matchKey)
		canPreserveExisting = sameSection && !downgradedFromSensitive
	}

	var matchPattern string
	if req.MatchPattern != nil {
		matchPattern = *req.MatchPattern
	} else if canPreserveExisting && usesMatchPattern {
		matchPattern = sanitizedExisting.MatchPattern
	}

	var replaceValue string
	if req.ReplaceValue != nil {
		replaceValue = *req.ReplaceValue
	} else if canPreserveExisting && usesReplaceValue {
		replaceValue = sanitizedExisting.ReplaceValue
	}

	r := traffic.RewriteRule{
		Name:         req.Name,
		Priority:     req.Priority,
		Enabled:      enabled,
		ScopeType:    req.ScopeType,
		ScopePattern: req.ScopePattern,
		Methods:      req.Methods,
		Section:      section,
		Action:       action,
		MatchKey:     req.MatchKey,
		MatchMode:    req.MatchMode,
		MatchPattern: matchPattern,
		ReplaceValue: replaceValue,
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
		in, err := validateProxyRewriteRuleReq(&rq, nil)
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
		"rules":                redactProxyRewriteRules(rules),
		"traffic_capture":      s.m.TrafficEnabled(),
		"active_rewrite_rules": activeCount,
	})
}

func (s *Server) trafficRevealRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	rule, err := pg.GetGlobalProxyRewriteRule(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	rule = sanitizeProxyRewriteRuleForRead(rule)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{
		"id":            rule.ID,
		"match_pattern": rule.MatchPattern,
		"replace_value": rule.ReplaceValue,
	})
}

func (s *Server) trafficCreateRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req, nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateGlobalProxyRewriteRule(in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则已保存但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, redactProxyRewriteRule(rule))
}

func (s *Server) trafficUpdateRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	existing, err := pg.GetGlobalProxyRewriteRule(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req, &existing)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateGlobalProxyRewriteRule(id, in)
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
	writeJSON(w, 200, redactProxyRewriteRule(rule))
}

func (s *Server) trafficDeleteRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	deleted, err := pg.DeleteGlobalProxyRewriteRule(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "rule not found")
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeJSON(w, 200, map[string]any{
			"deleted":      true,
			"reload_error": err.Error(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) trafficToggleRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated, err := pg.ToggleGlobalProxyRewriteRule(id, req.Enabled)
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

func (s *Server) trafficReorderRewriteRules(w http.ResponseWriter, r *http.Request) {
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
	if err := pg.ReorderGlobalProxyRewriteRules(req.IDs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "排序已保存但重载代理失败："+err.Error())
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
	writeJSON(w, 200, map[string]any{"ok": true, "rules": redactProxyRewriteRules(rules)})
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
	writeJSON(w, 200, map[string]any{"rules": redactProxyRewriteRules(rules)})
}

func (s *Server) taskRevealRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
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
	rule, err := pg.GetTaskProxyRewriteRule(taskID, ruleID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	rule = sanitizeProxyRewriteRuleForRead(rule)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{
		"id":            rule.ID,
		"match_pattern": rule.MatchPattern,
		"replace_value": rule.ReplaceValue,
	})
}

func (s *Server) taskCreateRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req, nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateTaskProxyRewriteRule(taskID, in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "规则已保存但重载代理失败："+err.Error())
		return
	}
	writeJSON(w, 200, redactProxyRewriteRule(rule))
}

func (s *Server) taskUpdateRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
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
	var req proxyRewriteRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	existing, err := pg.GetTaskProxyRewriteRule(taskID, ruleID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	in, err := validateProxyRewriteRuleReq(&req, &existing)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateTaskProxyRewriteRule(taskID, ruleID, in)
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
	writeJSON(w, 200, redactProxyRewriteRule(rule))
}

func (s *Server) taskDeleteRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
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
	deleted, err := pg.DeleteTaskProxyRewriteRule(taskID, ruleID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "rule not found")
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeJSON(w, 200, map[string]any{
			"deleted":      true,
			"reload_error": err.Error(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) taskToggleRewriteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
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
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated, err := pg.ToggleTaskProxyRewriteRule(taskID, ruleID, req.Enabled)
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

func (s *Server) taskReorderRewriteRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ReorderTaskProxyRewriteRules(taskID, req.IDs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.ReloadProxyRewriteRules(); err != nil {
		writeErr(w, 500, "排序已保存但重载代理失败："+err.Error())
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
	writeJSON(w, 200, map[string]any{"ok": true, "rules": redactProxyRewriteRules(rules)})
}
