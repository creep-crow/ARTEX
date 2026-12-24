package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "bad user id")
		return
	}
	user, err := pg.GetUserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if user == nil {
		writeErr(w, 404, db.ErrUserNotFound.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"user": user})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ID          string `json:"id"`
		Username    string `json:"username"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
		IsActive    *bool  `json:"is_active"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if msg := validateUsername(req.Username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validateEmail(req.Email); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if !db.ValidRole(req.Role) {
		writeErr(w, 400, "角色必须是 reviewer、operator 或 admin")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	user, err := pg.CreateUserAudited(
		strings.TrimSpace(req.ID),
		strings.TrimSpace(req.Username),
		strings.TrimSpace(req.Email),
		strings.TrimSpace(req.DisplayName),
		req.Role,
		string(hash),
		isActive,
		db.GovernanceAuditLogInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    actor.Role,
			Action:       "user.create",
			ResourceType: "user",
		},
	)
	if err != nil {
		if errors.Is(err, db.ErrUserConflict) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"user": user})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "bad user id")
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Email       *string `json:"email"`
		Role        *string `json:"role"`
		IsActive    *bool   `json:"is_active"`
		Password    *string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	upd := db.UserUpdate{
		DisplayName: req.DisplayName,
		IsActive:    req.IsActive,
	}
	if req.Email != nil {
		if msg := validateEmail(*req.Email); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		trimmed := strings.TrimSpace(*req.Email)
		upd.Email = &trimmed
	}
	if req.Role != nil {
		if !db.ValidRole(*req.Role) {
			writeErr(w, 400, "角色必须是 reviewer、operator 或 admin")
			return
		}
		upd.Role = req.Role
	}
	if req.Password != nil {
		if msg := validatePassword(*req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "密码加密失败")
			return
		}
		h := string(hash)
		upd.PasswordHash = &h
	}

	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	action := "user.update"
	if req.IsActive != nil && !*req.IsActive {
		action = "user.deactivate"
	}
	user, err := pg.UpdateUserAudited(id, upd, db.GovernanceAuditLogInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    actor.Role,
		Action:       action,
		ResourceType: "user",
		ResourceID:   id,
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrUserNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrLastAdmin):
			writeErr(w, 409, err.Error())
		case errors.Is(err, db.ErrUserConflict):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}

	writeJSON(w, 200, map[string]any{"user": user})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "bad user id")
		return
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	if err := pg.DeleteUserAudited(id, db.GovernanceAuditLogInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    actor.Role,
		Action:       "user.delete",
		ResourceType: "user",
		ResourceID:   id,
	}); err != nil {
		switch {
		case errors.Is(err, db.ErrUserNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrLastAdmin):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "bad user id")
		return
	}
	actor, ok := actorFromContext(r.Context())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	if err := pg.RevokeAllUserSessionsAudited(id, db.GovernanceAuditLogInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    actor.Role,
		Action:       "user.revoke_sessions",
		ResourceType: "user",
		ResourceID:   id,
	}); err != nil {
		if errors.Is(err, db.ErrUserNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listUserSessions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "bad user id")
		return
	}
	sessions, err := pg.ListUserSessions(id, 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sessions": sessions})
}

func (s *Server) getGovernanceAuditLogs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	entries, err := pg.ListGovernanceAuditLogs(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	red := s.redactor()
	for i := range entries {
		entries[i].Detail = redactRawJSON(red, entries[i].Detail)
	}
	writeJSON(w, 200, map[string]any{
		"entries":       entries,
		"policy_status": s.governancePolicyStatus(),
	})
}
