package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"
)

// InterceptContextEntry is a bounded, recorded session event, not model reasoning.
type InterceptContextEntry struct {
	Kind      string `json:"kind"`
	Tool      string `json:"tool,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Text      string `json:"text"`
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// InterceptAudit is captured at review time. It is deliberately excluded from
// polling/list responses; old rows have no audit instead of reconstructed data.
type InterceptAudit struct {
	RunID                  string                  `json:"run_id,omitempty"`
	ToolUseID              string                  `json:"tool_use_id,omitempty"`
	Correlation            string                  `json:"correlation"` // exact | ambiguous | unavailable
	InputDigest            string                  `json:"input_digest"`
	UserMessage            string                  `json:"user_message"`
	UserTruncated          bool                    `json:"user_truncated,omitempty"`
	Context                []InterceptContextEntry `json:"context"`
	ContextTruncated       bool                    `json:"context_truncated,omitempty"`
	CapturedAt             time.Time               `json:"captured_at"`
	ModelFallback          bool                    `json:"model_fallback,omitempty"`
	ModelInput             json.RawMessage         `json:"model_input,omitempty"`
	ModelInputDigest       string                  `json:"model_input_digest,omitempty"`
	InitialAction          string                  `json:"initial_action"`
	InitialReason          string                  `json:"initial_reason"`
	EffectiveAction        string                  `json:"effective_action,omitempty"`
	DecisionReason         string                  `json:"decision_reason,omitempty"`
	DecidedByID            string                  `json:"decided_by_id,omitempty"`
	DecidedByEmail         string                  `json:"decided_by_email,omitempty"`
	DecidedByRole          string                  `json:"decided_by_role,omitempty"`
	DecidedAt              *time.Time              `json:"decided_at,omitempty"`
	DecisionJustification  string                  `json:"decision_justification,omitempty"`
	DecidedBy              string                  `json:"decided_by,omitempty"`
	ResolutionType         string                  `json:"resolution_type,omitempty"`
	Rationale              string                  `json:"rationale,omitempty"`
	ConversationID         *int64                  `json:"conversation_id,omitempty"`
	ConvTitle              string                  `json:"conv_title,omitempty"`
	ConvAgentKey           string                  `json:"conv_agent_key,omitempty"`
	RuleName               string                  `json:"rule_name,omitempty"`
	ConfigDigest           string                  `json:"config_digest,omitempty"`
	ProfileID              int64                   `json:"profile_id,omitempty"`
	ExecutionStatus        string                  `json:"execution_status"`
	Output                 string                  `json:"output,omitempty"`
	OutputTruncated        bool                    `json:"output_truncated,omitempty"`
	ExecutionEndedAt       *time.Time              `json:"execution_ended_at,omitempty"`
	OriginalRuleID         int64                   `json:"original_rule_id,omitempty"`
	OriginalConversationID int64                   `json:"original_conversation_id,omitempty"`
}

type InterceptDetail struct {
	InterceptApprovalRow
	Audit *InterceptAudit `json:"audit"`
}

func (d *DB) GetInterceptDetail(id int64) (*InterceptDetail, error) {
	var out InterceptDetail
	var raw []byte
	err := d.QueryRow(approvalRowSelectWithAudit+` WHERE ip.id=$1`, id).Scan(
		&out.ID, &out.RuleID, &out.ConversationID, &out.TaskID, &out.AgentName,
		&out.ToolName, &out.ToolInput, &out.Status, &out.Reason, &out.DecidedAt, &out.CreatedAt,
		&out.DecisionSource, &out.DecidedByID, &out.DecidedByEmail, &out.DecidedByRole, &out.DecisionJustification,
		&out.DecidedBy, &out.ResolutionType, &out.Rationale,
		&out.EffectiveAction,
		&out.ConvTitle, &out.ConvAgentKey, &out.RuleName,
		&out.RuleStatus, &out.RuleRevokedAt, &out.RuleRevokedBy, &out.RuleRevocationReason,
		&raw,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.Audit); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// InterceptDecisionActor carries verified actor attribution and audit metadata for a human approval decision.
type InterceptDecisionActor struct {
	ID             string
	Email          string
	Role           string
	DecidedBy      string
	ResolutionType string
	Justification  string
	Rationale      string
}

// ResolveIntercept atomically settles a pending request. A timeout cannot
// overwrite a human decision and repeat decisions cannot rewrite history.
func (d *DB) ResolveIntercept(id int64, status, action, reason string) (bool, error) {
	return d.ResolveInterceptContext(context.Background(), id, status, action, reason)
}

// ResolveInterceptContext atomically settles a pending request using ctx.
func (d *DB) ResolveInterceptContext(ctx context.Context, id int64, status, action, reason string) (bool, error) {
	return d.ResolveInterceptWithActorContext(ctx, id, status, action, reason, InterceptDecisionActor{
		ResolutionType: defaultResolveResolutionType(status),
	})
}

// ResolveInterceptAudit atomically settles a pending request with explicit
// resolution_type, decided_by, and rationale fields mirrored into audit JSONB.
func (d *DB) ResolveInterceptAudit(id int64, status, action, reason, resolutionType, decidedBy, rationale string) (bool, error) {
	return d.ResolveInterceptAuditContext(context.Background(), id, status, action, reason, resolutionType, decidedBy, rationale)
}

// ResolveInterceptAuditContext atomically settles a pending request using ctx
// with explicit resolution_type, decided_by, and rationale fields mirrored into audit JSONB.
func (d *DB) ResolveInterceptAuditContext(ctx context.Context, id int64, status, action, reason, resolutionType, decidedBy, rationale string) (bool, error) {
	return d.ResolveInterceptWithActorContext(ctx, id, status, action, reason, InterceptDecisionActor{
		DecidedBy:      decidedBy,
		ResolutionType: resolutionType,
		Rationale:      rationale,
		Justification:  rationale,
	})
}

// ResolveInterceptWithActor atomically settles a pending request and persists
// the verified actor identifier, email, role, timestamp, and justification/rationale.
func (d *DB) ResolveInterceptWithActor(id int64, status, action, reason string, actor InterceptDecisionActor) (bool, error) {
	return d.ResolveInterceptWithActorContext(context.Background(), id, status, action, reason, actor)
}

func defaultResolveResolutionType(status string) string {
	switch status {
	case "timeout":
		return ResolutionTimeout
	case "allowed":
		return ResolutionHumanApproved
	case "denied":
		return ResolutionHumanDenied
	default:
		return ""
	}
}

// ResolveInterceptWithActorContext atomically settles a pending request using ctx
// and persists the verified actor identifier, email, role, timestamp, resolution_type,
// decided_by, rationale, and justification together with the corresponding
// governance_audit_logs row inside one SQL transaction (fail-closed).
func (d *DB) ResolveInterceptWithActorContext(ctx context.Context, id int64, status, action, reason string, actor InterceptDecisionActor) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	execution := "not_executed"
	if action == "allow" {
		execution = "awaiting_result"
	}
	resolutionType := actor.ResolutionType
	if resolutionType == "" {
		resolutionType = defaultResolveResolutionType(status)
	}
	decidedBy := actor.DecidedBy
	if decidedBy == "" {
		if actor.Email != "" {
			decidedBy = actor.Email
		} else if actor.ID != "" {
			decidedBy = actor.ID
		}
	}
	rationale := actor.Rationale
	if rationale == "" {
		rationale = actor.Justification
	}
	justification := actor.Justification
	if justification == "" {
		justification = rationale
	}
	decidedAt := time.Now().UTC()
	patchMap := map[string]any{
		"effective_action": action,
		"decision_reason":  reason,
		"execution_status": execution,
		"decided_at":       decidedAt,
	}
	if actor.ID != "" {
		patchMap["decided_by_id"] = actor.ID
	}
	if actor.Email != "" {
		patchMap["decided_by_email"] = actor.Email
	}
	if actor.Role != "" {
		patchMap["decided_by_role"] = actor.Role
	}
	if justification != "" {
		patchMap["decision_justification"] = justification
	}
	if resolutionType != "" {
		patchMap["resolution_type"] = resolutionType
	}
	if decidedBy != "" {
		patchMap["decided_by"] = decidedBy
	}
	if rationale != "" {
		patchMap["rationale"] = rationale
	}
	patch, err := json.Marshal(patchMap)
	if err != nil {
		return false, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck

	r, err := tx.ExecContext(ctx, `UPDATE intercept_pending
		SET status=$2,
		    decided_at=$5,
		    decided_by_id=$6,
		    decided_by_email=$7,
		    decided_by_role=$8,
		    decision_justification=$9,
		    resolution_type=$10,
		    decided_by=$11,
		    rationale=$12,
		    audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
        CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
        THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
        WHERE id=$1 AND status='pending'`,
		id, status, patch, action, decidedAt, actor.ID, actor.Email, actor.Role, justification, resolutionType, decidedBy, rationale)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, nil
	}

	if actor.ID != "" || actor.Email != "" || actor.Role != "" ||
		resolutionType == ResolutionHumanApproved || resolutionType == ResolutionHumanDenied {
		actorID := actor.ID
		if actorID == "" {
			actorID = decidedBy
		}
		if err := d.recordGovernanceAuditTxContext(ctx, tx, GovernanceAuditLogInput{
			ActorID:      actorID,
			ActorEmail:   actor.Email,
			ActorRole:    actor.Role,
			Action:       "approval." + status,
			ResourceType: "intercept_pending",
			ResourceID:   strconv.FormatInt(id, 10),
			Detail: map[string]any{
				"decision":      status,
				"rationale":     rationale,
				"justification": justification,
			},
		}); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// CompleteIntercept only updates the exact recorded call after it was allowed.
// A blocked tool_result must never be presented as a failed execution.
func (d *DB) CompleteIntercept(id int64, runID, toolUseID, status, output string, truncated bool) error {
	return d.CompleteInterceptContext(context.Background(), id, runID, toolUseID, status, output, truncated)
}

// CompleteInterceptContext updates the recorded execution result using ctx.
func (d *DB) CompleteInterceptContext(ctx context.Context, id int64, runID, toolUseID, status, output string, truncated bool) error {
	patch, err := json.Marshal(map[string]any{
		"execution_status": status, "output": output, "output_truncated": truncated,
		"execution_ended_at": time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE intercept_pending SET audit=audit || $4::jsonb
		WHERE id=$1 AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
		AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'`,
		id, runID, toolUseID, patch)
	return err
}
