package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Finding SLA policy setting keys (DefectDojo-aligned defaults: 7/30/90/120 days).
const (
	SettingFindingSLACriticalDays = "finding.sla.critical_days"
	SettingFindingSLAHighDays     = "finding.sla.high_days"
	SettingFindingSLAMediumDays   = "finding.sla.medium_days"
	SettingFindingSLALowDays      = "finding.sla.low_days"

	DefaultSLACriticalDays = 7
	DefaultSLAHighDays     = 30
	DefaultSLAMediumDays   = 90
	DefaultSLALowDays      = 120

	MaxSLADays          = 3650
	MaxFindingNoteRunes = 8000
	SLADueSoonWindow    = 3 * 24 * time.Hour

	FindingUnassignedAssignee = "__unassigned__"

	// findingDuplicateGraphLockKey serializes duplicate_of parent-chain validation,
	// linking, and finding deletion/repointing across concurrent transactions so
	// simultaneous edge insertions (e.g. A->B and C->D when B->C and D->A exist)
	// cannot both validate before either commits and form a cycle.
	// Reserved keys: 7337741001 schema, 7337741002 test suite, 7337741003 company
	// scope, 7337741004 finding evidence.
	findingDuplicateGraphLockKey int64 = 7337741005
)

// Finding SLA states for filtering and display.
const (
	FindingSLAOverdue = "overdue"
	FindingSLADueSoon = "due_soon"
	FindingSLAOnTrack = "on_track"
	FindingSLAClosed  = "closed"
	FindingSLANone    = "none"
)

// FindingNoteEntryType distinguishes manual comments from structured field-change events.
const (
	FindingNoteTypeComment = "note"
	FindingNoteTypeEvent   = "event"
)

// Triage validation sentinel errors mapped to 4xx HTTP responses by server handlers.
var (
	ErrDuplicateSelfReference = errors.New("漏洞不能将自身标记为重复项")
	ErrDuplicateCycle         = errors.New("检测到循环重复关联，请选择其他规范漏洞")
	ErrDuplicateTargetMissing = errors.New("目标规范漏洞不存在")
	ErrAssigneeInvalid        = errors.New("指定的负责人不存在或已停用")
	ErrNoteNotFound           = errors.New("研判备注不存在")
	ErrNoteNotEditable        = errors.New("系统活动记录不可编辑")
	ErrNoteEmpty              = errors.New("备注内容不能为空")
	ErrNoteTooLong            = fmt.Errorf("备注内容不能超过 %d 个字符", MaxFindingNoteRunes)
	ErrInvalidSLAPolicy       = errors.New("SLA 天数必须为 1 到 3650 之间的整数")
)

// FindingSLAPolicy holds per-severity remediation SLA windows in days.
type FindingSLAPolicy struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// DefaultFindingSLAPolicy returns the DefectDojo-aligned workspace defaults.
func DefaultFindingSLAPolicy() FindingSLAPolicy {
	return FindingSLAPolicy{
		Critical: DefaultSLACriticalDays,
		High:     DefaultSLAHighDays,
		Medium:   DefaultSLAMediumDays,
		Low:      DefaultSLALowDays,
	}
}

// DaysForSeverity returns the SLA window in days for the given severity level.
func (p FindingSLAPolicy) DaysForSeverity(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return p.Critical
	case SeverityHigh:
		return p.High
	case SeverityMedium:
		return p.Medium
	case SeverityLow:
		return p.Low
	default:
		return p.Medium
	}
}

// Validate checks that every severity window is within [1, MaxSLADays].
func (p FindingSLAPolicy) Validate() error {
	for _, days := range []int{p.Critical, p.High, p.Medium, p.Low} {
		if days < 1 || days > MaxSLADays {
			return ErrInvalidSLAPolicy
		}
	}
	return nil
}

// IsOpenFindingStatus reports whether a finding status is subject to active SLA tracking.
func IsOpenFindingStatus(status string) bool {
	switch status {
	case "", FindingPending, FindingInProgress, FindingConfirmed:
		return true
	default:
		return false
	}
}

// ComputeFindingSLAState returns the derived SLA state for a finding at time now.
func ComputeFindingSLAState(status string, dueAt *time.Time, now time.Time) string {
	if !IsOpenFindingStatus(status) {
		return FindingSLAClosed
	}
	if dueAt == nil {
		return FindingSLANone
	}
	if dueAt.Before(now) {
		return FindingSLAOverdue
	}
	if !dueAt.After(now.Add(SLADueSoonWindow)) {
		return FindingSLADueSoon
	}
	return FindingSLAOnTrack
}

// GetFindingSLAPolicy loads the workspace SLA policy from settings, falling back
// to DefectDojo-aligned defaults for any unset or invalid entry.
func (d *DB) GetFindingSLAPolicy() (FindingSLAPolicy, error) {
	p := DefaultFindingSLAPolicy()
	readDays := func(key string, fallback int) (int, error) {
		raw, ok, err := d.GetSetting(key)
		if err != nil {
			return fallback, err
		}
		if !ok || strings.TrimSpace(raw) == "" {
			return fallback, nil
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v < 1 || v > MaxSLADays {
			return fallback, nil
		}
		return v, nil
	}
	var err error
	if p.Critical, err = readDays(SettingFindingSLACriticalDays, p.Critical); err != nil {
		return p, err
	}
	if p.High, err = readDays(SettingFindingSLAHighDays, p.High); err != nil {
		return p, err
	}
	if p.Medium, err = readDays(SettingFindingSLAMediumDays, p.Medium); err != nil {
		return p, err
	}
	if p.Low, err = readDays(SettingFindingSLALowDays, p.Low); err != nil {
		return p, err
	}
	return p, nil
}

func getFindingSLAPolicyTx(ctx context.Context, tx *sql.Tx) (FindingSLAPolicy, error) {
	p := DefaultFindingSLAPolicy()
	rows, err := tx.QueryContext(ctx, `SELECT key, value FROM settings WHERE key IN ($1, $2, $3, $4)`,
		SettingFindingSLACriticalDays, SettingFindingSLAHighDays, SettingFindingSLAMediumDays, SettingFindingSLALowDays)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return p, err
		}
		days, convErr := strconv.Atoi(strings.TrimSpace(v))
		if convErr != nil || days < 1 || days > MaxSLADays {
			continue
		}
		switch k {
		case SettingFindingSLACriticalDays:
			p.Critical = days
		case SettingFindingSLAHighDays:
			p.High = days
		case SettingFindingSLAMediumDays:
			p.Medium = days
		case SettingFindingSLALowDays:
			p.Low = days
		}
	}
	return p, rows.Err()
}

// SetFindingSLAPolicyAudited persists the workspace SLA policy atomically with a
// governance audit event.
func (d *DB) SetFindingSLAPolicyAudited(ctx context.Context, policy FindingSLAPolicy, audit GovernanceAuditInput) (FindingSLAPolicy, error) {
	if err := policy.Validate(); err != nil {
		return FindingSLAPolicy{}, err
	}
	updates := map[string]string{
		SettingFindingSLACriticalDays: strconv.Itoa(policy.Critical),
		SettingFindingSLAHighDays:     strconv.Itoa(policy.High),
		SettingFindingSLAMediumDays:   strconv.Itoa(policy.Medium),
		SettingFindingSLALowDays:      strconv.Itoa(policy.Low),
	}
	if err := d.SetSettingsAudited(ctx, updates, audit); err != nil {
		return FindingSLAPolicy{}, err
	}
	return policy, nil
}

// FindingAssignee is a minimal active user representation for finding ownership.
type FindingAssignee struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
}

// ListActiveAssignees returns all active ARTEX users eligible for finding assignment.
func (d *DB) ListActiveAssignees() ([]FindingAssignee, error) {
	rows, err := d.Query(`SELECT id, username, COALESCE(display_name, ''), COALESCE(email, ''), role
		FROM users
		WHERE is_active = TRUE
		ORDER BY LOWER(COALESCE(NULLIF(display_name, ''), username)) ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingAssignee{}
	for rows.Next() {
		var u FindingAssignee
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// TriageActor identifies the authenticated principal performing a finding mutation or note action.
type TriageActor struct {
	ID   string
	Name string
	Role string
}

func (a TriageActor) normalized() TriageActor {
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = "ARTEX"
	}
	role := strings.TrimSpace(a.Role)
	if !ValidRole(role) {
		role = RoleAdmin
	}
	return TriageActor{
		ID:   strings.TrimSpace(a.ID),
		Name: name,
		Role: role,
	}
}

func nullableText(s string) any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return s
}

// FindingNote represents either a free-text triage comment ('note') or a
// structured field-change activity entry ('event') on a finding's timeline.
type FindingNote struct {
	ID           int64           `json:"id"`
	FindingID    int64           `json:"finding_id"`
	EntryType    string          `json:"entry_type"` // "note" | "event"
	Body         string          `json:"body"`
	EventKind    string          `json:"event_kind,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	AuthorID     string          `json:"author_id,omitempty"`
	AuthorName   string          `json:"author_name"`
	AuthorRole   string          `json:"author_role"`
	EditedByID   string          `json:"edited_by_id,omitempty"`
	EditedByName string          `json:"edited_by_name,omitempty"`
	EditedByRole string          `json:"edited_by_role,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    *time.Time      `json:"updated_at,omitempty"`
	EditedAt     *time.Time      `json:"edited_at,omitempty"`
}

func scanFindingNote(scanner interface{ Scan(...any) error }) (*FindingNote, error) {
	n := &FindingNote{}
	var authorID, editedByID sql.NullString
	var metaBytes []byte
	if err := scanner.Scan(
		&n.ID, &n.FindingID, &n.EntryType, &n.Body, &n.EventKind, &metaBytes,
		&authorID, &n.AuthorName, &n.AuthorRole,
		&editedByID, &n.EditedByName, &n.EditedByRole,
		&n.CreatedAt, &n.UpdatedAt, &n.EditedAt,
	); err != nil {
		return nil, err
	}
	if authorID.Valid {
		n.AuthorID = authorID.String
	}
	if editedByID.Valid {
		n.EditedByID = editedByID.String
	}
	if len(metaBytes) > 0 {
		n.Metadata = json.RawMessage(metaBytes)
	}
	return n, nil
}

const findingNoteCols = `id, finding_id, entry_type, body, event_kind, metadata,
	author_id, author_name, author_role,
	edited_by_id, edited_by_name, edited_by_role,
	created_at, updated_at, edited_at`

func validateNoteBody(raw string) (string, error) {
	body := strings.TrimSpace(raw)
	if body == "" {
		return "", ErrNoteEmpty
	}
	if utf8.RuneCountInString(body) > MaxFindingNoteRunes {
		return "", ErrNoteTooLong
	}
	return body, nil
}

// ListFindingNotes returns all triage notes and field-change activity entries
// for a finding in chronological order (oldest first).
func (d *DB) ListFindingNotes(findingID int64) ([]*FindingNote, error) {
	rows, err := d.Query(`SELECT `+findingNoteCols+`
		FROM finding_notes
		WHERE finding_id = $1
		ORDER BY created_at ASC, id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingNote{}
	for rows.Next() {
		n, err := scanFindingNote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func insertFindingNoteTx(ctx context.Context, tx *sql.Tx, findingID int64, entryType, body, eventKind string, metadata any, actor TriageActor) (*FindingNote, error) {
	actor = actor.normalized()
	metaJSON := []byte("{}")
	if metadata != nil {
		b, err := json.Marshal(metadata)
		if err != nil {
			return nil, err
		}
		metaJSON = b
	}
	row := tx.QueryRowContext(ctx, `INSERT INTO finding_notes (
		finding_id, entry_type, body, event_kind, metadata,
		author_id, author_name, author_role
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	RETURNING `+findingNoteCols,
		findingID, entryType, utf8Clean(body), eventKind, metaJSON,
		nullableText(actor.ID), utf8Clean(actor.Name), actor.Role,
	)
	return scanFindingNote(row)
}

// AddFindingNote creates a new author-attributed triage comment on a finding.
func (d *DB) AddFindingNote(ctx context.Context, findingID int64, body string, actor TriageActor) (*FindingNote, error) {
	cleaned, err := validateNoteBody(body)
	if err != nil {
		return nil, err
	}
	var note *FindingNote
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, findingID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrFindingNotFound
		}
		note, err = insertFindingNoteTx(ctx, tx, findingID, FindingNoteTypeComment, cleaned, "", nil, actor)
		return err
	})
	if err != nil {
		return nil, err
	}
	return note, nil
}

// EditFindingNote updates the body of an existing manual triage note and records
// editor attribution and edit timestamp. System activity events cannot be edited.
func (d *DB) EditFindingNote(ctx context.Context, findingID, noteID int64, body string, actor TriageActor) (*FindingNote, error) {
	cleaned, err := validateNoteBody(body)
	if err != nil {
		return nil, err
	}
	actor = actor.normalized()
	var updated *FindingNote
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var entryType string
		scanErr := tx.QueryRowContext(ctx,
			`SELECT entry_type FROM finding_notes WHERE id=$1 AND finding_id=$2 FOR UPDATE`,
			noteID, findingID,
		).Scan(&entryType)
		if scanErr == sql.ErrNoRows {
			return ErrNoteNotFound
		}
		if scanErr != nil {
			return scanErr
		}
		if entryType != FindingNoteTypeComment {
			return ErrNoteNotEditable
		}
		row := tx.QueryRowContext(ctx, `UPDATE finding_notes
			SET body = $1,
			    edited_by_id = $2,
			    edited_by_name = $3,
			    edited_by_role = $4,
			    edited_at = now(),
			    updated_at = now()
			WHERE id = $5 AND finding_id = $6
			RETURNING `+findingNoteCols,
			utf8Clean(cleaned), nullableText(actor.ID), utf8Clean(actor.Name), actor.Role, noteID, findingID,
		)
		updated, err = scanFindingNote(row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// FindingTriagePatch carries all optional fields for an atomic finding update.
// Pointer/flag pairs distinguish "omitted" from "explicitly cleared".
type FindingTriagePatch struct {
	Status    *string
	Severity  *string
	Name      *string
	VulnClass *string

	SetAssignee bool
	AssigneeID  string // "" = unassign

	SetDuplicateOf bool
	DuplicateOf    *int64 // nil = clear

	SetSLADueAt bool
	SLADueAt    *time.Time // nil = clear

	SetRiskAcceptedUntil bool
	RiskAcceptedUntil    *time.Time // nil = clear

	Note string // optional rationale note recorded alongside changes
}

// HasMutations reports whether at least one field or note is requested.
func (p FindingTriagePatch) HasMutations() bool {
	return p.Status != nil || p.Severity != nil || p.Name != nil || p.VulnClass != nil ||
		p.SetAssignee || p.SetDuplicateOf || p.SetSLADueAt || p.SetRiskAcceptedUntil ||
		strings.TrimSpace(p.Note) != ""
}

// PatchFindingResult summarizes the committed atomic triage update.
type PatchFindingResult struct {
	StatusFrom string
	StatusTo   string
	Notified   bool
	Changed    bool
}

// lockDuplicateGraphTx acquires the transaction-scoped advisory lock that
// serializes all duplicate_of graph mutations (linking and finding deletion).
// Callers that also lock finding rows FOR UPDATE must acquire this lock first
// to preserve a consistent lock order and avoid deadlocks.
func lockDuplicateGraphTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingDuplicateGraphLockKey); err != nil {
		return fmt.Errorf("lock duplicate graph: %w", err)
	}
	return nil
}

// validateDuplicateTargetTx checks that targetID exists, is not findingID, and
// does not form a cycle through existing duplicate_of links. It acquires the
// duplicate-graph advisory lock before reading the parent chain so concurrent
// transactions cannot interleave validation and commit a cycle.
func validateDuplicateTargetTx(ctx context.Context, tx *sql.Tx, findingID, targetID int64) (string, error) {
	if targetID <= 0 {
		return "", ErrDuplicateTargetMissing
	}
	if targetID == findingID {
		return "", ErrDuplicateSelfReference
	}
	if err := lockDuplicateGraphTx(ctx, tx); err != nil {
		return "", err
	}
	var targetTitle string
	var next sql.NullInt64
	err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(NULLIF(name, ''), vulnclass, ''), duplicate_of FROM findings WHERE id = $1`,
		targetID,
	).Scan(&targetTitle, &next)
	if err == sql.ErrNoRows {
		return "", ErrDuplicateTargetMissing
	}
	if err != nil {
		return "", err
	}
	visited := map[int64]bool{findingID: true, targetID: true}
	cur := next
	for cur.Valid {
		if cur.Int64 == findingID {
			return "", ErrDuplicateCycle
		}
		if visited[cur.Int64] {
			return "", ErrDuplicateCycle
		}
		visited[cur.Int64] = true
		var parent sql.NullInt64
		qErr := tx.QueryRowContext(ctx, `SELECT duplicate_of FROM findings WHERE id = $1`, cur.Int64).Scan(&parent)
		if qErr == sql.ErrNoRows {
			break
		}
		if qErr != nil {
			return "", qErr
		}
		cur = parent
	}
	return targetTitle, nil
}

func resolveActiveAssigneeTx(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return "", nil
	}
	var displayName, username string
	var isActive bool
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(display_name, ''), username, is_active FROM users WHERE id = $1`, userID).
		Scan(&displayName, &username, &isActive)
	if err == sql.ErrNoRows || !isActive {
		return "", ErrAssigneeInvalid
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(displayName) != "" {
		return strings.TrimSpace(displayName), nil
	}
	return username, nil
}

func lookupAssigneeDisplayTx(ctx context.Context, tx *sql.Tx, userID sql.NullString) string {
	if !userID.Valid || strings.TrimSpace(userID.String) == "" {
		return ""
	}
	var displayName, username string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(display_name, ''), username FROM users WHERE id = $1`, userID.String).
		Scan(&displayName, &username); err != nil {
		return userID.String
	}
	if strings.TrimSpace(displayName) != "" {
		return strings.TrimSpace(displayName)
	}
	return username
}

// PatchFindingTriage applies all requested finding updates, notification events,
// SLA recomputations, exploration node payload syncs, and timeline activity/note
// entries inside a single atomic database transaction.
func (d *DB) PatchFindingTriage(ctx context.Context, id int64, patch FindingTriagePatch, actor TriageActor) (PatchFindingResult, error) {
	actor = actor.normalized()
	if patch.Status != nil && !ValidFindingStatus(*patch.Status) {
		return PatchFindingResult{}, fmt.Errorf("invalid finding status: %s", *patch.Status)
	}
	if patch.Severity != nil && !ValidSeverity(*patch.Severity) {
		return PatchFindingResult{}, fmt.Errorf("invalid severity: %s", *patch.Severity)
	}
	noteText := strings.TrimSpace(patch.Note)
	if noteText != "" && utf8.RuneCountInString(noteText) > MaxFindingNoteRunes {
		return PatchFindingResult{}, ErrNoteTooLong
	}

	var res PatchFindingResult
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		return patchFindingTriageTx(ctx, tx, id, patch, actor, &res)
	})
	return res, err
}

func patchFindingTriageTx(ctx context.Context, tx *sql.Tx, id int64, patch FindingTriagePatch, actor TriageActor, res *PatchFindingResult) error {
	if patch.SetDuplicateOf {
		if err := lockDuplicateGraphTx(ctx, tx); err != nil {
			return err
		}
	}
	var (
		curNodeID       sql.NullInt64
		curStatus       string
		curSeverity     string
		curName         string
		curVulnClass    string
		curAssigneeID   sql.NullString
		curDuplicateOf  sql.NullInt64
		curSLAStartedAt sql.NullTime
		curSLADueAt     sql.NullTime
		curRiskUntil    sql.NullTime
		curCreatedAt    time.Time
	)
	err := tx.QueryRowContext(ctx, `SELECT
		node_id, COALESCE(status, 'pending'), severity, COALESCE(name, ''), vulnclass,
		assignee_id, duplicate_of, sla_started_at, sla_due_at, risk_accepted_until, created_at
		FROM findings WHERE id = $1 FOR UPDATE`, id).Scan(
		&curNodeID, &curStatus, &curSeverity, &curName, &curVulnClass,
		&curAssigneeID, &curDuplicateOf, &curSLAStartedAt, &curSLADueAt, &curRiskUntil, &curCreatedAt,
	)
	if err == sql.ErrNoRows {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}

	// Validate assignee & duplicate before mutating anything.
	var newAssigneeName string
	if patch.SetAssignee && strings.TrimSpace(patch.AssigneeID) != "" {
		newAssigneeName, err = resolveActiveAssigneeTx(ctx, tx, patch.AssigneeID)
		if err != nil {
			return err
		}
	}
	var newDuplicateTitle string
	if patch.SetDuplicateOf && patch.DuplicateOf != nil && *patch.DuplicateOf > 0 {
		newDuplicateTitle, err = validateDuplicateTargetTx(ctx, tx, id, *patch.DuplicateOf)
		if err != nil {
			return err
		}
	}

	// 1. Status change (atomic with notification event + last_status_updated_* attribution).
	if patch.Status != nil {
		from, found, changed, notified, txErr := SetFindingStatusTx(ctx, tx, id, *patch.Status)
		if txErr != nil {
			return txErr
		}
		if !found {
			return ErrFindingNotFound
		}
		res.StatusFrom = from
		res.StatusTo = *patch.Status
		res.Notified = notified
		if changed {
			res.Changed = true
			if _, err := tx.ExecContext(ctx, `UPDATE findings
				SET last_status_updated_at = now(),
				    last_status_updated_by_id = $2,
				    last_status_updated_by_name = $3,
				    last_status_updated_by_role = $4
				WHERE id = $1`,
				id, nullableText(actor.ID), utf8Clean(actor.Name), actor.Role,
			); err != nil {
				return err
			}
			meta := map[string]any{
				"field": "status",
				"from":  from,
				"to":    *patch.Status,
			}
			if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "status_changed", meta, actor); err != nil {
				return err
			}
		}
	}

	// 2. Severity change (+ exploration_node sync + automatic SLA recompute unless manually overridden).
	if patch.Severity != nil && *patch.Severity != curSeverity {
		res.Changed = true
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET severity = $1 WHERE id = $2`, *patch.Severity, id); err != nil {
			return err
		}
		if curNodeID.Valid {
			_, _ = tx.ExecContext(ctx, `UPDATE exploration_nodes
				SET payload = jsonb_set(payload, '{severity}', to_jsonb($1::text))
				WHERE id = $2`, *patch.Severity, curNodeID.Int64)
		}
		meta := map[string]any{
			"field": "severity",
			"from":  curSeverity,
			"to":    *patch.Severity,
		}
		if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "severity_changed", meta, actor); err != nil {
			return err
		}
		// Recompute SLA due date automatically from workspace policy when not overridden.
		if !patch.SetSLADueAt {
			policy, pErr := getFindingSLAPolicyTx(ctx, tx)
			if pErr != nil {
				return pErr
			}
			baseStart := curCreatedAt
			if curSLAStartedAt.Valid {
				baseStart = curSLAStartedAt.Time
			}
			newDue := baseStart.Add(time.Duration(policy.DaysForSeverity(*patch.Severity)) * 24 * time.Hour)
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET sla_started_at = $2, sla_due_at = $3 WHERE id = $1`,
				id, baseStart, newDue); err != nil {
				return err
			}
			curSLAStartedAt = sql.NullTime{Time: baseStart, Valid: true}
			curSLADueAt = sql.NullTime{Time: newDue, Valid: true}
		}
	}

	// 3. Name & VulnClass (+ exploration_node sync).
	if patch.Name != nil {
		trimmed := strings.TrimSpace(*patch.Name)
		if trimmed != curName {
			res.Changed = true
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET name = $1 WHERE id = $2`, trimmed, id); err != nil {
				return err
			}
			if curNodeID.Valid {
				_, _ = tx.ExecContext(ctx, `UPDATE exploration_nodes
					SET payload = jsonb_set(payload, '{name}', to_jsonb($1::text))
					WHERE id = $2`, trimmed, curNodeID.Int64)
			}
		}
	}
	if patch.VulnClass != nil {
		trimmed := strings.TrimSpace(*patch.VulnClass)
		if trimmed != curVulnClass {
			res.Changed = true
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET vulnclass = $1 WHERE id = $2`, trimmed, id); err != nil {
				return err
			}
			if curNodeID.Valid {
				_, _ = tx.ExecContext(ctx, `UPDATE exploration_nodes
					SET payload = jsonb_set(payload, '{vulnclass}', to_jsonb($1::text))
					WHERE id = $2`, trimmed, curNodeID.Int64)
			}
		}
	}

	// 4. Assignee change.
	if patch.SetAssignee {
		nextID := strings.TrimSpace(patch.AssigneeID)
		prevID := ""
		if curAssigneeID.Valid {
			prevID = curAssigneeID.String
		}
		if nextID != prevID {
			res.Changed = true
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET assignee_id = $2 WHERE id = $1`, id, nullableText(nextID)); err != nil {
				return err
			}
			prevName := lookupAssigneeDisplayTx(ctx, tx, curAssigneeID)
			meta := map[string]any{
				"field":     "assignee",
				"from_id":   prevID,
				"from_name": prevName,
				"to_id":     nextID,
				"to_name":   newAssigneeName,
			}
			if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "assignee_changed", meta, actor); err != nil {
				return err
			}
		}
	}

	// 5. Explicit SLA due date override.
	if patch.SetSLADueAt {
		var prevDue string
		if curSLADueAt.Valid {
			prevDue = curSLADueAt.Time.UTC().Format(time.RFC3339)
		}
		var nextDue string
		if patch.SLADueAt != nil {
			nextDue = patch.SLADueAt.UTC().Format(time.RFC3339)
		}
		if prevDue != nextDue {
			res.Changed = true
			if patch.SLADueAt != nil {
				baseStart := curCreatedAt
				if curSLAStartedAt.Valid {
					baseStart = curSLAStartedAt.Time
				}
				if _, err := tx.ExecContext(ctx, `UPDATE findings SET sla_started_at = $2, sla_due_at = $3 WHERE id = $1`,
					id, baseStart, patch.SLADueAt.UTC()); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, `UPDATE findings SET sla_due_at = NULL WHERE id = $1`, id); err != nil {
					return err
				}
			}
			meta := map[string]any{
				"field": "sla_due_at",
				"from":  prevDue,
				"to":    nextDue,
			}
			if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "sla_changed", meta, actor); err != nil {
				return err
			}
		}
	}

	// 6. Risk acceptance expiration date.
	if patch.SetRiskAcceptedUntil {
		var prevUntil string
		if curRiskUntil.Valid {
			prevUntil = curRiskUntil.Time.UTC().Format(time.RFC3339)
		}
		var nextUntil string
		if patch.RiskAcceptedUntil != nil {
			nextUntil = patch.RiskAcceptedUntil.UTC().Format(time.RFC3339)
		}
		if prevUntil != nextUntil {
			res.Changed = true
			var arg any
			if patch.RiskAcceptedUntil != nil {
				arg = patch.RiskAcceptedUntil.UTC()
			}
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET risk_accepted_until = $2 WHERE id = $1`, id, arg); err != nil {
				return err
			}
			meta := map[string]any{
				"field": "risk_accepted_until",
				"from":  prevUntil,
				"to":    nextUntil,
			}
			if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "risk_acceptance_changed", meta, actor); err != nil {
				return err
			}
		}
	}

	// 7. Duplicate parent link.
	if patch.SetDuplicateOf {
		var prevDup int64
		if curDuplicateOf.Valid {
			prevDup = curDuplicateOf.Int64
		}
		var nextDup int64
		if patch.DuplicateOf != nil && *patch.DuplicateOf > 0 {
			nextDup = *patch.DuplicateOf
		}
		if prevDup != nextDup {
			res.Changed = true
			var arg any
			if nextDup > 0 {
				arg = nextDup
			}
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET duplicate_of = $2 WHERE id = $1`, id, arg); err != nil {
				return err
			}
			meta := map[string]any{
				"field":    "duplicate_of",
				"from":     prevDup,
				"to":       nextDup,
				"to_title": newDuplicateTitle,
			}
			if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeEvent, "", "duplicate_changed", meta, actor); err != nil {
				return err
			}
		}
	}

	// 8. Optional rationale note attached to the triage action.
	if noteText := strings.TrimSpace(patch.Note); noteText != "" {
		var noteMeta map[string]any
		if patch.Status != nil && res.StatusFrom != "" && res.StatusFrom != *patch.Status {
			noteMeta = map[string]any{
				"status_from": res.StatusFrom,
				"status_to":   *patch.Status,
			}
		}
		if _, err := insertFindingNoteTx(ctx, tx, id, FindingNoteTypeComment, noteText, "", noteMeta, actor); err != nil {
			return err
		}
		res.Changed = true
	}

	return nil
}

// BatchFindingTriageInput extends batch status updates with optional triage
// metadata and rationale note applied atomically to every targeted finding.
type BatchFindingTriageInput struct {
	Status               string
	Note                 string
	SetAssignee          bool
	AssigneeID           string
	SetSLADueAt          bool
	SLADueAt             *time.Time
	SetRiskAcceptedUntil bool
	RiskAcceptedUntil    *time.Time
	SetDuplicateOf       bool
	DuplicateOf          *int64
}

// BatchPatchFindingTriage updates multiple findings' triage status (and optional
// assignee, SLA, risk acceptance expiration, duplicate link, and rationale note)
// atomically in a single evidence-locked transaction.
func (d *DB) BatchPatchFindingTriage(ctx context.Context, ids []int64, input BatchFindingTriageInput, actor TriageActor) (BatchFindingStatusResult, error) {
	status := strings.TrimSpace(input.Status)
	if status != "" {
		if !ValidFindingStatus(status) {
			return BatchFindingStatusResult{}, fmt.Errorf("invalid finding status: %s", input.Status)
		}
	} else if !input.SetAssignee && !input.SetSLADueAt {
		return BatchFindingStatusResult{}, fmt.Errorf("invalid finding status: %s", input.Status)
	}
	noteText := strings.TrimSpace(input.Note)
	if noteText != "" && utf8.RuneCountInString(noteText) > MaxFindingNoteRunes {
		return BatchFindingStatusResult{}, ErrNoteTooLong
	}
	sorted := uniqueSortedPositiveIDs(ids)
	res := BatchFindingStatusResult{
		UpdatedIDs:      make([]int64, 0, len(sorted)),
		UnchangedIDs:    []int64{},
		MissingIDs:      []int64{},
		NotifyFailedIDs: []int64{},
	}
	if len(sorted) == 0 {
		return res, nil
	}
	actor = actor.normalized()

	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if input.SetDuplicateOf {
			if err := lockDuplicateGraphTx(ctx, tx); err != nil {
				return err
			}
		}
		patch := FindingTriagePatch{
			Note:                 noteText,
			SetAssignee:          input.SetAssignee,
			AssigneeID:           input.AssigneeID,
			SetSLADueAt:          input.SetSLADueAt,
			SLADueAt:             input.SLADueAt,
			SetRiskAcceptedUntil: input.SetRiskAcceptedUntil,
			RiskAcceptedUntil:    input.RiskAcceptedUntil,
			SetDuplicateOf:       input.SetDuplicateOf,
			DuplicateOf:          input.DuplicateOf,
		}
		if status != "" {
			patch.Status = &status
		}
		for _, id := range sorted {
			var itemRes PatchFindingResult
			txErr := patchFindingTriageTx(ctx, tx, id, patch, actor, &itemRes)
			if errors.Is(txErr, ErrFindingNotFound) {
				res.MissingIDs = append(res.MissingIDs, id)
				continue
			}
			if txErr != nil {
				return txErr
			}
			if itemRes.Changed {
				res.UpdatedIDs = append(res.UpdatedIDs, id)
				if itemRes.StatusFrom != itemRes.StatusTo && !itemRes.Notified {
					res.NotifyFailedIDs = append(res.NotifyFailedIDs, id)
				}
			} else {
				res.UnchangedIDs = append(res.UnchangedIDs, id)
			}
		}
		return nil
	})
	if err != nil {
		return BatchFindingStatusResult{}, err
	}
	return res, nil
}

// repointDuplicateChildrenTx safely re-points or clears duplicate_of links
// referencing deletedID before deletedID is removed. If deletedID itself points
// to a parent finding not in deletedSet, children are re-pointed to that parent;
// otherwise their duplicate_of is cleared to NULL.
func repointDuplicateChildrenTx(ctx context.Context, tx *sql.Tx, deletedID int64, deletedSet map[int64]bool) error {
	if err := lockDuplicateGraphTx(ctx, tx); err != nil {
		return err
	}
	var parent sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT duplicate_of FROM findings WHERE id = $1`, deletedID).Scan(&parent)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var replacement any
	if parent.Valid && parent.Int64 != deletedID && !deletedSet[parent.Int64] {
		replacement = parent.Int64
	}
	_, err = tx.ExecContext(ctx, `UPDATE findings
		SET duplicate_of = CASE WHEN id = $2 THEN NULL ELSE $2 END
		WHERE duplicate_of = $1`, deletedID, replacement)
	return err
}
