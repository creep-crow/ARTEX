package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func triageCreateUserAndToken(t *testing.T, s *Server, h http.Handler, username, email, role, password string) (*db.User, string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	u, err := s.m.pg.CreateUser("", username, email, username, role, string(hash), true)
	if err != nil {
		t.Fatalf("CreateUser %s: %v", username, err)
	}
	rec := doAuthJSON(t, h, "", "POST", "/api/auth/login", map[string]any{
		"username": username,
		"password": password,
	})
	if rec.Code != 200 {
		t.Fatalf("login %s status=%d body=%s", username, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			return u, c.Value
		}
	}
	t.Fatalf("no session cookie returned for %s", username)
	return nil, ""
}

func TestFindingTriageRBACNotesDuplicatesAndSLAPolicy(t *testing.T) {
	s, h, _, _ := newIsolatedRBACTestServer(t)

	adminUser, adminTok := triageCreateUserAndToken(t, s, h, "admin_triage", "admin_triage@example.invalid", db.RoleAdmin, "adminpass123")
	opUser, opTok := triageCreateUserAndToken(t, s, h, "op_triage", "op_triage@example.invalid", db.RoleOperator, "oppass123456")
	_, revTok := triageCreateUserAndToken(t, s, h, "rev_triage", "rev_triage@example.invalid", db.RoleReviewer, "revpass12345")

	f1, err := s.m.pg.AddFinding(0, 0, "sqli", "SQL Injection in /api/orders", db.SeverityHigh, "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding f1: %v", err)
	}
	f2, err := s.m.pg.AddFinding(0, 0, "sqli", "Duplicate SQLi", db.SeverityHigh, "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding f2: %v", err)
	}
	f1Path := fmt.Sprintf("/api/exploration/findings/%d", f1)
	f2Path := fmt.Sprintf("/api/exploration/findings/%d", f2)

	// 1. All roles can read SLA policy, active assignees, and notes.
	for _, tok := range []string{revTok, opTok, adminTok} {
		if rec := doAuthJSON(t, h, tok, "GET", "/api/exploration/findings/sla-policy", nil); rec.Code != 200 {
			t.Fatalf("GET sla-policy = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if rec := doAuthJSON(t, h, tok, "GET", "/api/exploration/findings/assignees", nil); rec.Code != 200 {
			t.Fatalf("GET assignees = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if rec := doAuthJSON(t, h, tok, "GET", f1Path+"/notes", nil); rec.Code != 200 {
			t.Fatalf("GET notes = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	}

	// 2. Only admin can update SLA policy (both dedicated endpoint and /api/settings).
	slaPayload := map[string]any{"critical": 5, "high": 21, "medium": 60, "low": 90}
	if rec := doAuthJSON(t, h, revTok, "PUT", "/api/exploration/findings/sla-policy", slaPayload); rec.Code != 403 {
		t.Fatalf("reviewer PUT sla-policy = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, opTok, "PUT", "/api/exploration/findings/sla-policy", slaPayload); rec.Code != 403 {
		t.Fatalf("operator PUT sla-policy = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, opTok, "PUT", "/api/settings", map[string]any{"finding_sla_days": slaPayload}); rec.Code != 403 {
		t.Fatalf("operator PUT /api/settings finding_sla_days = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, revTok, "PUT", "/api/settings", map[string]any{"finding_sla_days": slaPayload}); rec.Code != 403 {
		t.Fatalf("reviewer PUT /api/settings finding_sla_days = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, adminTok, "PUT", "/api/exploration/findings/sla-policy", slaPayload); rec.Code != 200 {
		t.Fatalf("admin PUT sla-policy = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// 3. Reviewer cannot create notes or mutate finding triage fields.
	if rec := doAuthJSON(t, h, revTok, "POST", f1Path+"/notes", map[string]any{"body": "reviewer comment"}); rec.Code != 403 {
		t.Fatalf("reviewer POST note = %d, want 403", rec.Code)
	}
	if rec := doAuthJSON(t, h, revTok, "PATCH", f1Path, map[string]any{"assignee_id": opUser.ID}); rec.Code != 403 {
		t.Fatalf("reviewer PATCH finding = %d, want 403", rec.Code)
	}

	// 4. Operator can atomically assign owner, set risk acceptance expiration, transition status, and attach rationale note.
	rec := doAuthJSON(t, h, opTok, "PATCH", f1Path, map[string]any{
		"status":              db.FindingRiskAccepted,
		"assignee_id":         opUser.ID,
		"risk_accepted_until": "2027-06-01",
		"note":                "Accepted temporarily with WAF virtual patch",
	})
	if rec.Code != 200 {
		t.Fatalf("operator PATCH finding = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var dto FindingDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode FindingDTO: %v", err)
	}
	if dto.Status != db.FindingRiskAccepted || dto.AssigneeID != opUser.ID || dto.RiskAcceptedUntil == "" {
		t.Fatalf("unexpected FindingDTO after triage patch: %+v", dto)
	}
	if dto.LastStatusUpdatedRole != db.RoleOperator {
		t.Fatalf("LastStatusUpdatedRole = %q, want operator", dto.LastStatusUpdatedRole)
	}

	// 5. Duplicate self-link and cycle return 400.
	if rec := doAuthJSON(t, h, opTok, "PATCH", f1Path, map[string]any{"duplicate_of": f1}); rec.Code != http.StatusBadRequest {
		t.Fatalf("self duplicate PATCH = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthJSON(t, h, opTok, "PATCH", f2Path, map[string]any{
		"status":       db.FindingDuplicate,
		"duplicate_of": strconv.FormatInt(f1, 10),
		"note":         "Same root cause as canonical finding",
	}); rec.Code != 200 {
		t.Fatalf("link f2->f1 PATCH = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuthJSON(t, h, opTok, "PATCH", f1Path, map[string]any{"duplicate_of": f2}); rec.Code != http.StatusBadRequest {
		t.Fatalf("cycle duplicate PATCH = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}

	// 6. Operator can create and edit notes; reviewer can read full timeline.
	rec = doAuthJSON(t, h, opTok, "POST", f1Path+"/notes", map[string]any{"body": "Initial investigation note"})
	if rec.Code != 201 {
		t.Fatalf("POST note = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var createdNote db.FindingNote
	if err := json.Unmarshal(rec.Body.Bytes(), &createdNote); err != nil {
		t.Fatalf("decode created note: %v", err)
	}
	rec = doAuthJSON(t, h, adminTok, "PATCH", fmt.Sprintf("%s/notes/%d", f1Path, createdNote.ID), map[string]any{"body": "Edited by admin"})
	if rec.Code != 200 {
		t.Fatalf("PATCH note = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var editedNote db.FindingNote
	if err := json.Unmarshal(rec.Body.Bytes(), &editedNote); err != nil {
		t.Fatalf("decode edited note: %v", err)
	}
	if editedNote.Body != "Edited by admin" || editedNote.EditedAt == nil || editedNote.EditedByID != adminUser.ID {
		t.Fatalf("unexpected editedNote: %+v", editedNote)
	}

	// 7. Legacy caller sending only {"status":"confirmed"} continues to pass without new fields (and preserves assignee_id).
	rec = doAuthJSON(t, h, opTok, "PATCH", f1Path, map[string]any{"status": db.FindingConfirmed})
	if rec.Code != 200 {
		t.Fatalf("legacy PATCH status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var afterLegacy FindingDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &afterLegacy); err != nil {
		t.Fatalf("decode afterLegacy: %v", err)
	}
	if afterLegacy.AssigneeID != opUser.ID || afterLegacy.RiskAcceptedUntil == "" {
		t.Fatalf("omitted fields should remain intact after legacy PATCH, got %+v", afterLegacy)
	}

	// 7b. Explicit null clears optional triage fields on single-finding PATCH.
	rec = doAuthJSON(t, h, opTok, "PATCH", f1Path, map[string]any{
		"assignee_id":         nil,
		"risk_accepted_until": nil,
	})
	if rec.Code != 200 {
		t.Fatalf("explicit null clear PATCH = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var afterClear FindingDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &afterClear); err != nil {
		t.Fatalf("decode afterClear: %v", err)
	}
	if afterClear.AssigneeID != "" || afterClear.RiskAcceptedUntil != "" {
		t.Fatalf("explicit null should clear assignee_id and risk_accepted_until, got %+v", afterClear)
	}

	// 8. Batch status update accepts optional rationale note atomically.
	if rec := doAuthJSON(t, h, opTok, "PATCH", "/api/exploration/findings/batch/status", map[string]any{
		"ids":    []int64{f1, f2},
		"status": db.FindingFalsePositive,
		"note":   "Batch dismissed after verification",
	}); rec.Code != 200 {
		t.Fatalf("batch status with note = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}
