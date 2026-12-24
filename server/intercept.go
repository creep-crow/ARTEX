package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/norma/llm"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so judge spend can be queried apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	return guard.NewWithInterceptor(s.m.interceptor)
}

// wireInterceptReviewer installs the LLM fallback judge into the interceptor. The
// judge runs only on tool calls that matched no rule (see intercept.Judge). It
// resolves the configured judge profile (0 → active/default), builds a provider,
// runs a one-shot JSON classification with an explanation for every verdict.
func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		if profileID == 0 {
			if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
				profileID = p.ID
			}
		}
		if profileID == 0 {
			return intercept.Decision{}, fmt.Errorf("未配置可用的裁判模型")
		}
		prov, _, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
		}
		// Tag this call's usage as the "judge" lane so the config page can report
		// how much the fallback approval has spent, separate from model profiles.
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		text, err := reviewCompletion(ctx, prov, prompt, input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		v := intercept.ParseVerdict(text)
		if v.Action == "" {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("模型裁决格式无效，必须包含裁决、实际操作、成功后的后果和命中规则")
		}
		return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
	})
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	return streamCollectText(ctx, prov, prompt, string(user))
}

// streamCollectText runs a single non-streaming-style completion (thinking off,
// low temperature, bounded output) and returns the concatenated text. The
// budget includes the explanation and complete closing JSON delimiters.
func streamCollectText(ctx context.Context, prov llm.Provider, system, user string) (string, error) {
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   1024,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateInterceptRuleAudited(r.Context(), req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, s.auditInput(r, req.Reason))
	if err != nil {
		writeGovernanceErr(w, err)
		return
	}
	s.m.interceptor.Invalidate()
	s.recordAudit(r, "policy.create", "intercept_rule", strconv.FormatInt(rule.ID, 10), map[string]any{"name": rule.Name, "action": rule.Action})
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateInterceptRuleAudited(r.Context(), id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, s.auditInput(r, req.Reason))
	if err != nil {
		writeGovernanceErr(w, err)
		return
	}
	s.m.interceptor.Invalidate()
	s.recordAudit(r, "policy.update", "intercept_rule", strconv.FormatInt(rule.ID, 10), map[string]any{"name": rule.Name, "action": rule.Action})
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	s.interceptRevokeRuleWithRequirement(w, r, false)
}

func (s *Server) interceptRevokeRule(w http.ResponseWriter, r *http.Request) {
	s.interceptRevokeRuleWithRequirement(w, r, true)
}

func (s *Server) interceptRevokeRuleWithRequirement(w http.ResponseWriter, r *http.Request, requireReason bool) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	bodyReason, err := decodeOptionalReason(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	audit := s.auditInput(r, bodyReason)
	if requireReason && audit.Reason == "" {
		writeErr(w, 400, "撤销规则必须填写变更原因")
		return
	}
	if audit.Reason == "" {
		audit.Reason = "revoked"
	}
	rule, err := pg.RevokeInterceptRuleAudited(r.Context(), id, audit)
	if err != nil {
		writeGovernanceErr(w, err)
		return
	}
	s.m.interceptor.Invalidate()
	s.recordAudit(r, "policy.delete", "intercept_rule", strconv.FormatInt(id, 10), nil)
	writeJSON(w, 200, map[string]any{"deleted": id, "revoked": true, "rule": rule})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, err := pg.ToggleInterceptRuleAudited(r.Context(), id, req.Enabled, s.auditInput(r, req.Reason)); err != nil {
		writeGovernanceErr(w, err)
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func redactInterceptPending(red *redact.Redactor, p *db.InterceptPending) {
	if p == nil {
		return
	}
	if red == nil {
		red = redact.Default()
	}
	p.ToolInput = redactRawJSON(red, p.ToolInput)
	p.Reason = red.Redact(p.Reason)
	p.Rationale = red.Redact(p.Rationale)
	p.DecisionJustification = red.Redact(p.DecisionJustification)
	p.AgentName = red.Redact(p.AgentName)
}

func redactInterceptApprovalRow(red *redact.Redactor, r *db.InterceptApprovalRow) {
	if r == nil {
		return
	}
	if red == nil {
		red = redact.Default()
	}
	redactInterceptPending(red, &r.InterceptPending)
	r.RuleName = red.Redact(r.RuleName)
	r.ConvTitle = red.Redact(r.ConvTitle)
	r.ConvAgentKey = red.Redact(r.ConvAgentKey)
	r.RuleRevocationReason = red.Redact(r.RuleRevocationReason)
}

// redactInterceptRecord redacts either a *db.InterceptPending or an enriched
// *db.InterceptApprovalRow (including added display fields such as rule_name,
// conv_title, conv_agent_key, and rule_revocation_reason). Supporting both
// concrete types keeps interceptGetOne compatible with enriched
// GetInterceptPending rows.
func redactInterceptRecord(red *redact.Redactor, rec any) {
	switch v := rec.(type) {
	case *db.InterceptApprovalRow:
		redactInterceptApprovalRow(red, v)
	case *db.InterceptPending:
		redactInterceptPending(red, v)
	}
}

func redactInterceptAudit(red *redact.Redactor, a *db.InterceptAudit) {
	if a == nil {
		return
	}
	if red == nil {
		red = redact.Default()
	}
	a.UserMessage = red.Redact(a.UserMessage)
	for i := range a.Context {
		a.Context[i].Text = red.Redact(a.Context[i].Text)
	}
	a.ModelInput = redactRawJSON(red, a.ModelInput)
	a.InitialReason = red.Redact(a.InitialReason)
	a.DecisionReason = red.Redact(a.DecisionReason)
	a.DecisionJustification = red.Redact(a.DecisionJustification)
	a.Rationale = red.Redact(a.Rationale)
	a.Output = red.Redact(a.Output)
	a.RuleName = red.Redact(a.RuleName)
	a.ConvTitle = red.Redact(a.ConvTitle)
	a.ConvAgentKey = red.Redact(a.ConvAgentKey)
}

func redactInterceptDetail(red *redact.Redactor, d *db.InterceptDetail) {
	if d == nil {
		return
	}
	redactInterceptApprovalRow(red, &d.InterceptApprovalRow)
	redactInterceptAudit(red, d.Audit)
}

func utcSecondPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC().Truncate(time.Second)
	return &u
}
func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	red := s.redactor()
	for i := range pending {
		redactInterceptPending(red, &pending[i])
	}
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	redactInterceptApprovalRow(s.redactor(), p)
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	red := s.redactor()
	if q.Get("page") == "" && q.Get("size") == "" && filter.IsEmpty() {
		items, err := pg.ListTaskIntercepts(taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		for i := range items {
			redactInterceptApprovalRow(red, &items[i])
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	for i := range items {
		redactInterceptApprovalRow(red, &items[i])
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	red := s.redactor()
	if q.Get("page") == "" && q.Get("size") == "" && filter.IsEmpty() {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		for i := range items {
			redactInterceptApprovalRow(red, &items[i])
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	for i := range items {
		redactInterceptApprovalRow(red, &items[i])
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

const (
	maxRationaleRunes      = 1000
	maxFilterParamRunes    = 200
	maxInterceptExportRows = 5000
)

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{
		Status:         q.Get("status"),
		DecisionSource: q.Get("decision_source"),
		ResolutionType: q.Get("resolution_type"),
		ToolName:       strings.TrimSpace(q.Get("tool_name")),
		DecidedBy:      strings.TrimSpace(q.Get("decided_by")),
	}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status 必须是 pending、allowed、denied 或 timeout")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "unknown":
	default:
		return filter, fmt.Errorf("decision_source 必须是 model、rule 或 unknown")
	}
	switch filter.ResolutionType {
	case "", db.ResolutionHumanApproved, db.ResolutionHumanDenied,
		db.ResolutionAutoAllowed, db.ResolutionAutoDenied,
		db.ResolutionTimeout, db.ResolutionCanceled:
	default:
		return filter, fmt.Errorf("resolution_type 必须是 human_approved、human_denied、auto_allowed、auto_denied、timeout 或 canceled")
	}
	if utf8.RuneCountInString(filter.ToolName) > maxFilterParamRunes {
		return filter, fmt.Errorf("tool_name 长度不能超过 %d 个字符", maxFilterParamRunes)
	}
	if utf8.RuneCountInString(filter.DecidedBy) > maxFilterParamRunes {
		return filter, fmt.Errorf("decided_by 长度不能超过 %d 个字符", maxFilterParamRunes)
	}
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		t, err := time.Parse(time.RFC3339Nano, rawFrom)
		if err != nil {
			return filter, fmt.Errorf("from 必须是合法的 RFC3339 时间戳")
		}
		filter.From = &t
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		t, err := time.Parse(time.RFC3339Nano, rawTo)
		if err != nil {
			return filter, fmt.Errorf("to 必须是合法的 RFC3339 时间戳")
		}
		filter.To = &t
	}
	if filter.From != nil && filter.To != nil && filter.From.After(*filter.To) {
		return filter, fmt.Errorf("from 不能晚于 to")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (int, int) {
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}

func verifiedActorIdentity(actor Actor) string {
	if email := strings.TrimSpace(actor.Email); email != "" {
		return email
	}
	if username := strings.TrimSpace(actor.Username); username != "" {
		return username
	}
	return strings.TrimSpace(actor.ID)
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision      string `json:"decision"`      // "allowed" | "denied"
		Rationale     string `json:"rationale"`     // required human rationale
		Justification string `json:"justification"` // alias for rationale
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision 必须是 allowed 或 denied")
		return
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	rationale := strings.TrimSpace(req.Rationale)
	if rationale == "" {
		rationale = strings.TrimSpace(req.Justification)
	}
	if rationale == "" {
		writeErr(w, 400, "rationale 不能为空")
		return
	}
	if utf8.RuneCountInString(rationale) > maxRationaleRunes {
		writeErr(w, 400, fmt.Sprintf("rationale 长度不能超过 %d 个字符", maxRationaleRunes))
		return
	}
	decidedBy := verifiedActorIdentity(actor)
	if err := s.m.interceptor.DecideWithActor(id, req.Decision == "allowed", intercept.DecideActor{
		ID:            actor.ID,
		Email:         actor.Email,
		Role:          actor.Role,
		DecidedBy:     decidedBy,
		Justification: rationale,
		Rationale:     rationale,
	}); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	redactedRationale := s.redactor().Redact(rationale)
	writeJSON(w, 200, map[string]any{
		"ok":                     true,
		"decision":               req.Decision,
		"decided_by":             decidedBy,
		"decided_by_id":          actor.ID,
		"decided_by_email":       actor.Email,
		"decided_by_role":        actor.Role,
		"rationale":              redactedRationale,
		"decision_justification": redactedRationale,
	})
}

// interceptExportRecord is the default audit export projection. Raw tool_input
// is intentionally omitted so credentials, tokens, or passwords inside tool
// arguments are not exposed when audit files are shared.
type interceptExportRecord struct {
	ApprovalID      int64      `json:"approval_id"`
	TaskID          string     `json:"task_id,omitempty"`
	ConversationID  *int64     `json:"conversation_id,omitempty"`
	AgentName       string     `json:"agent_name"`
	ToolName        string     `json:"tool_name"`
	Status          string     `json:"status"`
	EffectiveAction string     `json:"effective_action,omitempty"`
	DecisionSource  string     `json:"decision_source"`
	ResolutionType  string     `json:"resolution_type"`
	DecidedBy       string     `json:"decided_by"`
	DecidedByID     string     `json:"decided_by_id,omitempty"`
	DecidedByEmail  string     `json:"decided_by_email,omitempty"`
	DecidedByRole   string     `json:"decided_by_role,omitempty"`
	DecidedAt       *time.Time `json:"decided_at"`
	CreatedAt       time.Time  `json:"created_at"`
	Reason          string     `json:"reason"`
	Rationale       string     `json:"rationale"`
	RuleName        string     `json:"rule_name,omitempty"`
	RuleStatus      string     `json:"rule_status,omitempty"`
	RuleRevokedAt   *time.Time `json:"rule_revoked_at,omitempty"`
	RuleRevokedBy   string     `json:"rule_revoked_by,omitempty"`
}

// sanitizeCSVCell neutralizes spreadsheet formula injection prefixes (=, +, -, @, tab, CR).
func sanitizeCSVCell(value string) string {
	if value == "" {
		return value
	}
	first := value[0]
	if first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r' {
		return "'" + value
	}
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" {
		tf := trimmed[0]
		if tf == '=' || tf == '+' || tf == '-' || tf == '@' {
			return "'" + value
		}
	}
	return value
}

func (s *Server) interceptHistoryExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeErr(w, 400, "format 必须是 csv 或 json")
		return
	}
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	limit := atoiDefault(q.Get("limit"), maxInterceptExportRows)
	if limit < 1 || limit > maxInterceptExportRows {
		limit = maxInterceptExportRows
	}
	taskID := strings.TrimSpace(q.Get("task_id"))
	rows, err := pg.ListInterceptsForExport(taskID, filter, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	red := s.redactor()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if format == "json" {
		records := make([]interceptExportRecord, 0, len(rows))
		for _, row := range rows {
			task := ""
			if row.TaskID != nil {
				task = *row.TaskID
			}
			records = append(records, interceptExportRecord{
				ApprovalID:      row.ID,
				TaskID:          task,
				ConversationID:  row.ConversationID,
				AgentName:       red.Redact(row.AgentName),
				ToolName:        row.ToolName,
				Status:          row.Status,
				EffectiveAction: row.EffectiveAction,
				DecisionSource:  row.DecisionSource,
				ResolutionType:  row.ResolutionType,
				DecidedBy:       row.DecidedBy,
				DecidedByID:     row.DecidedByID,
				DecidedByEmail:  row.DecidedByEmail,
				DecidedByRole:   row.DecidedByRole,
				DecidedAt:       utcSecondPtr(row.DecidedAt),
				CreatedAt:       row.CreatedAt.UTC().Truncate(time.Second),
				Reason:          red.Redact(row.Reason),
				Rationale:       red.Redact(row.Rationale),
				RuleName:        red.Redact(row.RuleName),
				RuleStatus:      row.RuleStatus,
				RuleRevokedAt:   utcSecondPtr(row.RuleRevokedAt),
				RuleRevokedBy:   row.RuleRevokedBy,
			})
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="approval-audit-export.json"`)
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(records)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="approval-audit-export.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"approval_id", "task_id", "conversation_id", "agent_name", "tool_name",
		"status", "decision_source", "resolution_type",
		"decided_by", "decided_by_id", "decided_by_email", "decided_by_role",
		"decided_at", "created_at", "reason", "rationale", "rule_name",
		"effective_action", "rule_status", "rule_revoked_at", "rule_revoked_by",
	})
	for _, row := range rows {
		task := ""
		if row.TaskID != nil {
			task = *row.TaskID
		}
		convID := ""
		if row.ConversationID != nil {
			convID = strconv.FormatInt(*row.ConversationID, 10)
		}
		decidedAt := ""
		if row.DecidedAt != nil {
			decidedAt = row.DecidedAt.UTC().Format(time.RFC3339)
		}
		ruleRevokedAt := ""
		if row.RuleRevokedAt != nil {
			ruleRevokedAt = row.RuleRevokedAt.UTC().Format(time.RFC3339)
		}
		_ = cw.Write([]string{
			strconv.FormatInt(row.ID, 10),
			sanitizeCSVCell(task),
			convID,
			sanitizeCSVCell(red.Redact(row.AgentName)),
			sanitizeCSVCell(row.ToolName),
			sanitizeCSVCell(row.Status),
			sanitizeCSVCell(row.DecisionSource),
			sanitizeCSVCell(row.ResolutionType),
			sanitizeCSVCell(row.DecidedBy),
			sanitizeCSVCell(row.DecidedByID),
			sanitizeCSVCell(row.DecidedByEmail),
			sanitizeCSVCell(row.DecidedByRole),
			decidedAt,
			row.CreatedAt.UTC().Format(time.RFC3339),
			sanitizeCSVCell(red.Redact(row.Reason)),
			sanitizeCSVCell(red.Redact(row.Rationale)),
			sanitizeCSVCell(red.Redact(row.RuleName)),
			sanitizeCSVCell(row.EffectiveAction),
			sanitizeCSVCell(row.RuleStatus),
			ruleRevokedAt,
			sanitizeCSVCell(row.RuleRevokedBy),
		})
	}
	cw.Flush()
}

// --- tool-config (全局工具拦截范围) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
		Reason       string   `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	if err := s.m.interceptor.SetEnabledToolsAudited(r.Context(), req.EnabledTools, s.auditInput(r, req.Reason)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (全局模型兜底) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		intercept.JudgeConfig
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action 必须是 allow、ask 或 deny")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action 必须是 allow 或 deny")
		return
	}
	if err := s.m.interceptor.SetJudgeConfigAudited(r.Context(), req.JudgeConfig, s.auditInput(r, req.Reason)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
	Reason         string `json:"reason"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name 不能为空")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target 必须是 tool_name 或 tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type 必须是 string 或 regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern 不能为空")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action 必须是 allow、deny 或 ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern 不是有效正则：%w", err)
		}
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	redactInterceptDetail(s.redactor(), detail)
	writeJSON(w, 200, detail)
}

// The navigation endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	checkDeletedConversation := func() bool {
		// Conversation deletion now preserves approval audit rows with conversation_id=NULL.
		// A stale source link still carries its conversation ID, allowing a precise 410 Gone
		// message without retaining deleted conversations.
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				writeErr(w, 500, getErr.Error())
				return true
			}
			if conv == nil {
				writeErr(w, http.StatusGone, db.ErrInterceptConversationDeleted.Error())
				return true
			}
		}
		return false
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) || errors.Is(err, db.ErrInterceptConversationDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		if checkDeletedConversation() {
			return
		}
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		if checkDeletedConversation() {
			return
		}
		writeErr(w, 404, "审批记录已被删除或不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}
