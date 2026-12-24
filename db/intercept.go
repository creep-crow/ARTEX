package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// InterceptRule is one row of intercept_rules.
type InterceptRule struct {
	ID               int64      `json:"id"`
	Name             string     `json:"name"`
	Enabled          bool       `json:"enabled"`
	Priority         int        `json:"priority"`
	MatchTarget      string     `json:"match_target"`
	MatchType        string     `json:"match_type"`
	Pattern          string     `json:"pattern"`
	Action           string     `json:"action"`
	Message          string     `json:"message"`
	TimeoutEnabled   bool       `json:"timeout_enabled"`
	TimeoutSeconds   int        `json:"timeout_seconds"`
	TimeoutAction    string     `json:"timeout_action"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokedBy        string     `json:"revoked_by,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// InterceptPending resolution types persisted on intercept_pending.resolution_type.
const (
	ResolutionHumanApproved = "human_approved"
	ResolutionHumanDenied   = "human_denied"
	ResolutionAutoAllowed   = "auto_allowed"
	ResolutionAutoDenied    = "auto_denied"
	ResolutionTimeout       = "timeout"
	ResolutionCanceled      = "canceled"
)

// InterceptPending is one row of intercept_pending.
type InterceptPending struct {
	ID                    int64           `json:"id"`
	RuleID                *int64          `json:"rule_id"`
	ConversationID        *int64          `json:"conversation_id"`
	TaskID                *string         `json:"task_id"`
	AgentName             string          `json:"agent_name"`
	ToolName              string          `json:"tool_name"`
	ToolInput             json.RawMessage `json:"tool_input"`
	Status                string          `json:"status"`
	DecisionSource        string          `json:"decision_source"`
	DecidedBy             string          `json:"decided_by"`
	ResolutionType        string          `json:"resolution_type"`
	Rationale             string          `json:"rationale"`
	Reason                string          `json:"reason"` // 规则 message 或模型判定理由(前缀 [模型])
	DecidedByID           string          `json:"decided_by_id,omitempty"`
	DecidedByEmail        string          `json:"decided_by_email,omitempty"`
	DecidedByRole         string          `json:"decided_by_role,omitempty"`
	DecisionJustification string          `json:"decision_justification,omitempty"`
	DecidedAt             *time.Time      `json:"decided_at"`
	CreatedAt             time.Time       `json:"created_at"`
}

const interceptRuleCols = `id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, status, revoked_at, revoked_by, revocation_reason, created_at, updated_at`

func scanInterceptRule(row interface{ Scan(...any) error }) (InterceptRule, error) {
	var r InterceptRule
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority,
		&r.MatchTarget, &r.MatchType, &r.Pattern, &r.Action, &r.Message,
		&r.TimeoutEnabled, &r.TimeoutSeconds, &r.TimeoutAction,
		&r.Status, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason,
		&r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListInterceptRules returns all rules ordered by priority DESC then id.
func (d *DB) ListInterceptRules() ([]InterceptRule, error) {
	rows, err := d.Query(`SELECT ` + interceptRuleCols + ` FROM intercept_rules ORDER BY priority DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptRule
	for rows.Next() {
		r, err := scanInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateInterceptRule inserts a new rule with a default audit entry.
func (d *DB) CreateInterceptRule(name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (InterceptRule, error) {
	return d.CreateInterceptRuleAudited(context.Background(), name, matchTarget, matchType, pattern, action, message, priority, enabled, timeoutEnabled, timeoutSeconds, timeoutAction, GovernanceAuditInput{})
}

func lockInterceptRule(id int64) func(context.Context, *sql.Tx) (InterceptRule, error) {
	return func(ctx context.Context, tx *sql.Tx) (InterceptRule, error) {
		return scanInterceptRule(tx.QueryRowContext(ctx, `SELECT `+interceptRuleCols+` FROM intercept_rules WHERE id=$1 FOR UPDATE`, id))
	}
}

func interceptRuleStatus(r InterceptRule) string { return r.Status }

// CreateInterceptRuleAudited inserts a new intercept rule and appends an audit
// event in the same SQL transaction.
func (d *DB) CreateInterceptRuleAudited(ctx context.Context, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string, audit GovernanceAuditInput) (InterceptRule, error) {
	return createAuditedRule(
		ctx, d, audit, "intercept_rule",
		func(ctx context.Context, tx *sql.Tx) (InterceptRule, error) {
			return scanInterceptRule(tx.QueryRowContext(ctx, `
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, status)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'active')
RETURNING `+interceptRuleCols,
				name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction))
		},
		func(rule InterceptRule) string { return strconv.FormatInt(rule.ID, 10) },
	)
}

// UpdateInterceptRuleAudited updates an active rule and records an audit event
// atomically in one transaction.
func (d *DB) UpdateInterceptRuleAudited(ctx context.Context, id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string, audit GovernanceAuditInput) (InterceptRule, error) {
	return mutateAuditedRule(
		ctx, d, audit, "intercept_rule", strconv.FormatInt(id, 10), "rule.updated",
		lockInterceptRule(id), interceptRuleStatus, nil,
		func(ctx context.Context, tx *sql.Tx, _ GovernanceAuditInput) (InterceptRule, error) {
			return scanInterceptRule(tx.QueryRowContext(ctx, `
UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
WHERE id=$1
RETURNING `+interceptRuleCols,
				id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction))
		},
	)
}

// DeleteInterceptRule soft-deletes (revokes) a rule instead of hard-deleting it
// so historical intercept_pending.rule_id foreign keys remain intact.
func (d *DB) DeleteInterceptRule(id int64) error {
	_, err := d.RevokeInterceptRuleAudited(context.Background(), id, GovernanceAuditInput{Reason: "revoked"})
	return err
}

// RevokeInterceptRuleAudited transitions an active intercept rule to revoked
// state (preserving the row and FK references) and writes a rule.revoked audit
// event in the same SQL transaction.
func (d *DB) RevokeInterceptRuleAudited(ctx context.Context, id int64, audit GovernanceAuditInput) (InterceptRule, error) {
	return mutateAuditedRule(
		ctx, d, audit, "intercept_rule", strconv.FormatInt(id, 10), "rule.revoked",
		lockInterceptRule(id), interceptRuleStatus, nil,
		func(ctx context.Context, tx *sql.Tx, in GovernanceAuditInput) (InterceptRule, error) {
			return scanInterceptRule(tx.QueryRowContext(ctx, `
UPDATE intercept_rules
   SET status='revoked', enabled=false, revoked_at=NOW(), revoked_by=$2, revocation_reason=$3
WHERE id=$1
RETURNING `+interceptRuleCols, id, in.Actor, in.Reason))
		},
	)
}

// ToggleInterceptRuleAudited flips enabled on an active rule and records an
// audit event in the same SQL transaction.
func (d *DB) ToggleInterceptRuleAudited(ctx context.Context, id int64, enabled bool, audit GovernanceAuditInput) (InterceptRule, error) {
	return mutateAuditedRule(
		ctx, d, audit, "intercept_rule", strconv.FormatInt(id, 10), "rule.toggled",
		lockInterceptRule(id), interceptRuleStatus, nil,
		func(ctx context.Context, tx *sql.Tx, _ GovernanceAuditInput) (InterceptRule, error) {
			return scanInterceptRule(tx.QueryRowContext(ctx, `
UPDATE intercept_rules SET enabled=$2 WHERE id=$1
RETURNING `+interceptRuleCols, id, enabled))
		},
	)
}

// CreateInterceptPending inserts a pending approval record and returns its ID.
// convID == 0 → conversation_id stored as NULL (background task).
// taskID == "" → task_id stored as NULL.
func (d *DB) CreateInterceptPending(ruleID, convID int64, taskID, agentName, toolName string, input []byte, reason string, audits ...*InterceptAudit) (int64, error) {
	raw := json.RawMessage(input)
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var convIDPtr *int64
	if convID != 0 {
		convIDPtr = &convID
	}
	var taskIDPtr *string
	if taskID != "" {
		taskIDPtr = &taskID
	}
	// ruleID == 0 → NULL: the LLM fallback judge has no owning rule.
	var ruleIDPtr *int64
	if ruleID != 0 {
		ruleIDPtr = &ruleID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw, reason, interceptSource(ruleID, reason), d.marshalInterceptAudit(ruleID, convID, audits)).Scan(&id)
	return id, err
}

// CreateDecidedIntercept inserts an intercept_pending row ALREADY in a final state
// (status = 'allowed' | 'denied'), decided_at stamped now. Used to log allow/deny
// rule matches for observability — they don't block and need no user action, so unlike
// CreateInterceptPending (which starts 'pending') this records the outcome directly.
func (d *DB) CreateDecidedIntercept(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audits ...*InterceptAudit) (int64, error) {
	raw := json.RawMessage(input)
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var convIDPtr *int64
	if convID != 0 {
		convIDPtr = &convID
	}
	var taskIDPtr *string
	if taskID != "" {
		taskIDPtr = &taskID
	}
	// ruleID == 0 → NULL: the LLM fallback judge has no owning rule.
	var ruleIDPtr *int64
	if ruleID != 0 {
		ruleIDPtr = &ruleID
	}
	resolutionType := autoResolutionType(status)
	if len(audits) > 0 && audits[0] != nil && audits[0].ResolutionType == "" && resolutionType != "" {
		audits[0].ResolutionType = resolutionType
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, resolution_type, audit)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10, $11) RETURNING id`,
		ruleIDPtr, convIDPtr, taskIDPtr, agentName, toolName, raw, status, reason, interceptSource(ruleID, reason), resolutionType, d.marshalInterceptAudit(ruleID, convID, audits)).Scan(&id)
	return id, err
}

func autoResolutionType(status string) string {
	switch status {
	case "allowed":
		return ResolutionAutoAllowed
	case "denied":
		return ResolutionAutoDenied
	case "timeout":
		return ResolutionTimeout
	default:
		return ""
	}
}

const interceptPendingCols = `id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, created_at, decision_source, COALESCE(decided_by_id,''), COALESCE(decided_by_email,''), COALESCE(decided_by_role,''), COALESCE(decision_justification,''), COALESCE(decided_by,''), COALESCE(resolution_type,''), COALESCE(rationale,'')`

func scanInterceptPending(s interface{ Scan(...any) error }, p *InterceptPending) error {
	return s.Scan(&p.ID, &p.RuleID, &p.ConversationID, &p.TaskID, &p.AgentName,
		&p.ToolName, &p.ToolInput, &p.Status, &p.Reason, &p.DecidedAt, &p.CreatedAt, &p.DecisionSource,
		&p.DecidedByID, &p.DecidedByEmail, &p.DecidedByRole, &p.DecisionJustification,
		&p.DecidedBy, &p.ResolutionType, &p.Rationale)
}

// ListPendingIntercepts returns all unresolved approval requests, newest first.
func (d *DB) ListPendingIntercepts() ([]InterceptPending, error) {
	rows, err := d.Query(`SELECT ` + interceptPendingCols + ` FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptPending
	for rows.Next() {
		var p InterceptPending
		if err := scanInterceptPending(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetInterceptPending returns one approval record enriched with rule and conversation
// context (nil if absent), without loading the full audit JSONB blob.
func (d *DB) GetInterceptPending(id int64) (*InterceptApprovalRow, error) {
	var r InterceptApprovalRow
	err := scanInterceptApprovalRow(
		d.QueryRow(approvalRowSelect+` WHERE ip.id=$1`, id),
		&r,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &r, err
}

// ApprovalDecisionRevocationModeImmutable is the default PQ-4 policy mode:
// resolved approval decisions remain immutable and cannot be revoked.
const ApprovalDecisionRevocationModeImmutable = "immutable"

// ValidateApprovalDecisionRevocationMode validates the PQ-4 decision revocation
// configuration flag. Individual decision revocation is policy-gated and disabled
// by default, so only "immutable" is currently permitted.
func ValidateApprovalDecisionRevocationMode(mode string) error {
	if strings.TrimSpace(mode) != ApprovalDecisionRevocationModeImmutable {
		return fmt.Errorf("approval_decision_revocation_mode %q is not permitted; only %q is enabled under current policy (PQ-4)", mode, ApprovalDecisionRevocationModeImmutable)
	}
	return nil
}

// InterceptApprovalRow is intercept_pending enriched with conversation and rule info.
type InterceptApprovalRow struct {
	InterceptPending
	EffectiveAction      string     `json:"effective_action,omitempty"`
	ConvTitle            string     `json:"conv_title"`
	ConvAgentKey         string     `json:"conv_agent_key"`
	RuleName             string     `json:"rule_name"`
	RuleStatus           string     `json:"rule_status,omitempty"`
	RuleRevokedAt        *time.Time `json:"rule_revoked_at,omitempty"`
	RuleRevokedBy        string     `json:"rule_revoked_by,omitempty"`
	RuleRevocationReason string     `json:"rule_revocation_reason,omitempty"`
}

func scanInterceptApprovalRow(rows interface{ Scan(...any) error }, r *InterceptApprovalRow) error {
	return rows.Scan(
		&r.ID, &r.RuleID, &r.ConversationID, &r.TaskID, &r.AgentName,
		&r.ToolName, &r.ToolInput, &r.Status, &r.Reason, &r.DecidedAt, &r.CreatedAt,
		&r.DecisionSource, &r.DecidedByID, &r.DecidedByEmail, &r.DecidedByRole, &r.DecisionJustification,
		&r.DecidedBy, &r.ResolutionType, &r.Rationale,
		&r.EffectiveAction,
		&r.ConvTitle, &r.ConvAgentKey, &r.RuleName,
		&r.RuleStatus, &r.RuleRevokedAt, &r.RuleRevokedBy, &r.RuleRevocationReason,
	)
}

// Keep legacy rows without decision_source consistent with their displayed source.
const approvalDecisionSource = `COALESCE(NULLIF(ip.decision_source,''), CASE
 WHEN ip.rule_id IS NOT NULL THEN 'rule'
 WHEN ip.reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END)`

const approvalRowColumns = `ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
       ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decided_at, ip.created_at, ` + approvalDecisionSource + `,
       COALESCE(ip.decided_by_id,''), COALESCE(ip.decided_by_email,''), COALESCE(ip.decided_by_role,''), COALESCE(ip.decision_justification,''),
       COALESCE(ip.decided_by,''), COALESCE(ip.resolution_type,''), COALESCE(ip.rationale,''),
       COALESCE(NULLIF(ip.audit->>'effective_action',''), '') AS effective_action,
       COALESCE(NULLIF(c.title,''), NULLIF(ip.audit->>'conv_title',''), '') AS conv_title,
       COALESCE(NULLIF(c.agent_key,''), NULLIF(ip.audit->>'conv_agent_key',''), '') AS conv_agent_key,
       COALESCE(NULLIF(ir.name,''), NULLIF(ip.audit->>'rule_name',''), '') AS rule_name,
       COALESCE(ir.status,'') AS rule_status,
       ir.revoked_at AS rule_revoked_at,
       COALESCE(ir.revoked_by,'') AS rule_revoked_by,
       COALESCE(ir.revocation_reason,'') AS rule_revocation_reason`

const approvalRowJoins = `
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`

const approvalRowSelect = `SELECT ` + approvalRowColumns + approvalRowJoins
const approvalRowSelectWithAudit = `SELECT ` + approvalRowColumns + `, ip.audit` + approvalRowJoins

func interceptSource(ruleID int64, reason string) string {
	if ruleID != 0 {
		return "rule"
	}
	if strings.HasPrefix(reason, "[模型]") {
		return "model"
	}
	return "unknown"
}

func (d *DB) marshalInterceptAudit(ruleID, convID int64, audits []*InterceptAudit) any {
	if len(audits) == 0 || audits[0] == nil {
		return nil
	}
	a := *audits[0]
	if convID != 0 {
		if a.ConversationID == nil {
			cid := convID
			a.ConversationID = &cid
		}
		if a.ConvTitle == "" || a.ConvAgentKey == "" {
			var title, agentKey string
			if err := d.QueryRow(`SELECT COALESCE(title,''), COALESCE(agent_key,'') FROM conversations WHERE id=$1`, convID).Scan(&title, &agentKey); err == nil {
				if a.ConvTitle == "" {
					a.ConvTitle = title
				}
				if a.ConvAgentKey == "" {
					a.ConvAgentKey = agentKey
				}
			}
		}
	}
	if ruleID != 0 && (a.RuleName == "" || a.ConfigDigest == "") {
		if r, err := scanInterceptRule(d.QueryRow(`SELECT `+interceptRuleCols+` FROM intercept_rules WHERE id=$1`, ruleID)); err == nil {
			if a.RuleName == "" {
				a.RuleName = r.Name
			}
			if a.ConfigDigest == "" {
				if rawRule, mErr := json.Marshal(r); mErr == nil {
					a.ConfigDigest = digestCanonicalJSON(rawRule)
				}
			}
		}
	}
	raw, err := json.Marshal(&a)
	if err != nil {
		return nil
	}
	return raw
}

func digestCanonicalJSON(input []byte) string {
	var value any
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	if dec.Decode(&value) == nil {
		if canonical, err := json.Marshal(value); err == nil {
			input = canonical
		}
	}
	h := sha256.Sum256(input)
	return hex.EncodeToString(h[:])
}

// ListAllIntercepts returns up to limit intercept_pending rows (newest first)
// joined with conversation and rule info.
func (d *DB) ListAllIntercepts(limit int) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` ORDER BY ip.created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// InterceptApprovalFilter combines exact status, trigger source, resolution,
// actor, tool name, and created_at range filters. Empty/nil fields include all values.
type InterceptApprovalFilter struct {
	Status         string
	DecisionSource string
	ResolutionType string
	ToolName       string
	DecidedBy      string
	From           *time.Time
	To             *time.Time
}

// IsEmpty reports whether no filter criteria are set.
func (f InterceptApprovalFilter) IsEmpty() bool {
	return f.Status == "" &&
		f.DecisionSource == "" &&
		f.ResolutionType == "" &&
		f.ToolName == "" &&
		f.DecidedBy == "" &&
		f.From == nil &&
		f.To == nil
}

func buildInterceptFilterWhere(taskID string, filter InterceptApprovalFilter) (string, []any) {
	conditions := []string{}
	args := []any{}
	add := func(column, value string) {
		if value != "" {
			args = append(args, value)
			conditions = append(conditions, column+"=$"+fmt.Sprint(len(args)))
		}
	}
	add("ip.task_id", taskID)
	add("ip.status", filter.Status)
	add(approvalDecisionSource, filter.DecisionSource)
	add("ip.resolution_type", filter.ResolutionType)
	add("ip.tool_name", filter.ToolName)
	add("ip.decided_by", filter.DecidedBy)
	if filter.From != nil {
		args = append(args, *filter.From)
		conditions = append(conditions, "ip.created_at>=$"+fmt.Sprint(len(args)))
	}
	if filter.To != nil {
		args = append(args, *filter.To)
		conditions = append(conditions, "ip.created_at<=$"+fmt.Sprint(len(args)))
	}
	if len(conditions) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

// ListInterceptsForExport returns bounded filtered rows ordered newest first for audit export.
func (d *DB) ListInterceptsForExport(taskID string, filter InterceptApprovalFilter, limit int) ([]InterceptApprovalRow, error) {
	if limit <= 0 {
		limit = 5000
	}
	where, args := buildInterceptFilterWhere(taskID, filter)
	limitArg := len(args) + 1
	dataQ := approvalRowSelect + where +
		" ORDER BY ip.created_at DESC, ip.id DESC LIMIT $" + fmt.Sprint(limitArg)
	args = append(args, limit)
	rows, err := d.Query(dataQ, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InterceptApprovalRow{}
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllInterceptsPage returns one 1-based page and the total matching count.
func (d *DB) ListAllInterceptsPage(page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	return d.listInterceptsPage("", page, size, filter)
}

// ListTaskIntercepts returns all intercept_pending rows for a specific task (newest first).
func (d *DB) ListTaskIntercepts(taskID string) ([]InterceptApprovalRow, error) {
	rows, err := d.Query(approvalRowSelect+` WHERE ip.task_id=$1 ORDER BY ip.created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptApprovalRow
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTaskInterceptsPage is the paginated variant of ListTaskIntercepts.
func (d *DB) ListTaskInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	return d.listInterceptsPage(taskID, page, size, filter)
}

func (d *DB) listInterceptsPage(taskID string, page, size int, filter InterceptApprovalFilter) ([]InterceptApprovalRow, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	offset := (page - 1) * size

	where, args := buildInterceptFilterWhere(taskID, filter)
	var total int
	if err := d.QueryRow("SELECT COUNT(*) FROM intercept_pending ip"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limitArg := len(args) + 1
	offsetArg := limitArg + 1
	dataQ := approvalRowSelect + where +
		" ORDER BY ip.created_at DESC, ip.id DESC LIMIT $" + fmt.Sprint(limitArg) +
		" OFFSET $" + fmt.Sprint(offsetArg)
	args = append(args, size, offset)
	rows, err := d.Query(dataQ, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []InterceptApprovalRow{}
	for rows.Next() {
		var r InterceptApprovalRow
		if err := scanInterceptApprovalRow(rows, &r); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}
