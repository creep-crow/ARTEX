package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) triageActorFromRequest(r *http.Request) db.TriageActor {
	if actor, ok := actorFromContext(r.Context()); ok {
		return actorToTriageActor(actor)
	}
	if tok, _, _ := s.extractToken(r); tok != "" {
		if actor, err := s.lookupActorByToken(tok); err == nil && actor != nil {
			return actorToTriageActor(*actor)
		}
	}
	return db.TriageActor{
		Name: "ARTEX",
		Role: db.RoleAdmin,
	}
}

func actorToTriageActor(a Actor) db.TriageActor {
	name := strings.TrimSpace(a.DisplayName)
	if name == "" {
		name = strings.TrimSpace(a.Username)
	}
	if name == "" {
		name = strings.TrimSpace(a.Email)
	}
	if name == "" {
		name = a.ID
	}
	return db.TriageActor{
		ID:   a.ID,
		Name: name,
		Role: a.Role,
	}
}

// optionalRawJSON distinguishes an omitted JSON object key (Present == false)
// from an explicit JSON null or value (Present == true). Unlike *json.RawMessage,
// encoding/json invokes UnmarshalJSON on a non-pointer value even for JSON null,
// allowing PATCH handlers to treat explicit null as "clear field".
type optionalRawJSON struct {
	Present bool
	Raw     json.RawMessage
}

func (o *optionalRawJSON) UnmarshalJSON(data []byte) error {
	o.Present = true
	o.Raw = append(o.Raw[:0], data...)
	return nil
}

func parseOptionalTriageTimestamp(raw json.RawMessage) (*time.Time, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("时间格式需为 RFC3339 或 YYYY-MM-DD")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		utc := t.UTC()
		return &utc, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		endOfDay := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
		return &endOfDay, nil
	}
	return nil, errors.New("时间格式需为 RFC3339 或 YYYY-MM-DD")
}

func parseOptionalTriageString(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("字段必须为字符串或 null")
	}
	return strings.TrimSpace(s), nil
}

func parseOptionalFindingRef(raw json.RawMessage) (*int64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, errors.New("duplicate_of 格式错误")
		}
		s = strings.TrimSpace(strings.TrimPrefix(s, "#"))
		if s == "" || s == "0" {
			return nil, nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("duplicate_of 无效: %s", s)
		}
		return &v, nil
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, errors.New("duplicate_of 格式错误")
	}
	if v == 0 {
		return nil, nil
	}
	if v < 0 {
		return nil, fmt.Errorf("duplicate_of 无效: %d", v)
	}
	return &v, nil
}

func writeFindingTriageErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrFindingNotFound):
		writeErr(w, 404, "finding not found")
	case errors.Is(err, db.ErrNoteNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, db.ErrDuplicateSelfReference),
		errors.Is(err, db.ErrDuplicateCycle),
		errors.Is(err, db.ErrDuplicateTargetMissing),
		errors.Is(err, db.ErrAssigneeInvalid),
		errors.Is(err, db.ErrNoteEmpty),
		errors.Is(err, db.ErrNoteTooLong),
		errors.Is(err, db.ErrNoteNotEditable),
		errors.Is(err, db.ErrInvalidSLAPolicy):
		writeErr(w, 400, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

// getFindingSLAPolicy serves GET /api/exploration/findings/sla-policy.
func (s *Server) getFindingSLAPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	policy, err := pg.GetFindingSLAPolicy()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, policy)
}

// putFindingSLAPolicy serves PUT /api/exploration/findings/sla-policy (admin-only).
func (s *Server) putFindingSLAPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Critical int    `json:"critical"`
		High     int    `json:"high"`
		Medium   int    `json:"medium"`
		Low      int    `json:"low"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	policy := db.FindingSLAPolicy{
		Critical: req.Critical,
		High:     req.High,
		Medium:   req.Medium,
		Low:      req.Low,
	}
	saved, err := pg.SetFindingSLAPolicyAudited(r.Context(), policy, s.auditInput(r, req.Reason))
	if err != nil {
		writeFindingTriageErr(w, err)
		return
	}
	writeJSON(w, 200, saved)
}

// listFindingAssignees serves GET /api/exploration/findings/assignees (all authenticated roles).
func (s *Server) listFindingAssignees(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListActiveAssignees()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

// listFindingNotes serves GET /api/exploration/findings/{id}/notes.
func (s *Server) listFindingNotes(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	notes, err := pg.ListFindingNotes(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": notes})
}

// createFindingNote serves POST /api/exploration/findings/{id}/notes.
func (s *Server) createFindingNote(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	note, err := pg.AddFindingNote(r.Context(), id, req.Body, s.triageActorFromRequest(r))
	if err != nil {
		writeFindingTriageErr(w, err)
		return
	}
	writeJSON(w, 201, note)
}

// editFindingNote serves PATCH /api/exploration/findings/{id}/notes/{noteId}.
func (s *Server) editFindingNote(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	noteID := int64(atoiDefault(r.PathValue("noteId"), 0))
	if id <= 0 || noteID <= 0 {
		writeErr(w, 400, "bad finding or note id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	note, err := pg.EditFindingNote(r.Context(), id, noteID, req.Body, s.triageActorFromRequest(r))
	if err != nil {
		writeFindingTriageErr(w, err)
		return
	}
	writeJSON(w, 200, note)
}
