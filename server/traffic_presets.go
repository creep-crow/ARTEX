package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const maxTrafficPresetRequestBytes = 128 << 10

type trafficPresetRequest struct {
	Name        *string                 `json:"name"`
	Description *string                 `json:"description"`
	Visibility  *string                 `json:"visibility"`
	Filters     *db.TrafficFilterConfig `json:"filters"`
}

func parseQueryBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// parseQueryList parses repeated query params and/or comma-separated values
// into a deduplicated slice of non-empty tokens.
func parseQueryList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		for part := range strings.SplitSeq(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func decodeTrafficPresetRequest(w http.ResponseWriter, r *http.Request, req *trafficPresetRequest) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxTrafficPresetRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	if err := json.Unmarshal(body, req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func validateTrafficPresetRequest(req trafficPresetRequest) error {
	if req.Name != nil {
		name := strings.Join(strings.Fields(*req.Name), " ")
		if utf8.RuneCountInString(name) > db.MaxTrafficPresetNameRunes {
			return fmt.Errorf("name 最多 %d 个字符", db.MaxTrafficPresetNameRunes)
		}
	}
	if req.Description != nil {
		desc := strings.TrimSpace(*req.Description)
		if utf8.RuneCountInString(desc) > db.MaxTrafficPresetDescRunes {
			return fmt.Errorf("description 最多 %d 个字符", db.MaxTrafficPresetDescRunes)
		}
	}
	if req.Visibility != nil {
		vis := strings.ToLower(strings.TrimSpace(*req.Visibility))
		if vis != "" && vis != db.TrafficPresetVisibilityPrivate && vis != db.TrafficPresetVisibilityShared {
			return fmt.Errorf("visibility 仅支持 private 或 shared")
		}
	}
	return nil
}

func writeTrafficPresetErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTrafficFilterPresetInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTrafficFilterPresetBuiltin):
		writeErr(w, http.StatusForbidden, "内置预设不可修改或删除，可复制后自定义")
	case errors.Is(err, db.ErrTrafficFilterPresetForbidden):
		writeErr(w, http.StatusForbidden, "无权修改或删除他人的共享预设")
	case errors.Is(err, db.ErrTrafficFilterPresetNameConflict):
		writeErr(w, http.StatusConflict, "预设名称已存在")
	case errors.Is(err, db.ErrTrafficFilterPresetNotFound):
		writeErr(w, http.StatusNotFound, "traffic filter preset not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) pgListTrafficPresets(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	presets, err := pg.ListTrafficFilterPresets(requestAuthSubject(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": presets})
}

func (s *Server) pgCreateTrafficPreset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req trafficPresetRequest
	if !decodeTrafficPresetRequest(w, r, &req) {
		return
	}
	if err := validateTrafficPresetRequest(req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var filters db.TrafficFilterConfig
	if req.Filters != nil {
		filters = *req.Filters
	}
	preset, err := pg.CreateTrafficFilterPreset(db.TrafficFilterPresetInput{
		Name:        stringValue(req.Name),
		Description: stringValue(req.Description),
		Owner:       requestAuthSubject(r),
		Visibility:  stringValue(req.Visibility),
		Filters:     filters,
	})
	if err != nil {
		writeTrafficPresetErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, preset)
}

func (s *Server) pgUpdateTrafficPreset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad traffic preset id")
		return
	}
	var req trafficPresetRequest
	if !decodeTrafficPresetRequest(w, r, &req) {
		return
	}
	if err := validateTrafficPresetRequest(req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name == nil && req.Description == nil && req.Visibility == nil && req.Filters == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供 name、description、visibility 或 filters")
		return
	}
	preset, err := pg.PatchTrafficFilterPreset(id, requestAuthSubject(r), db.TrafficFilterPresetPatch{
		Name:        req.Name,
		Description: req.Description,
		Visibility:  req.Visibility,
		Filters:     req.Filters,
	})
	if err != nil {
		writeTrafficPresetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preset)
}

func (s *Server) pgDeleteTrafficPreset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad traffic preset id")
		return
	}
	deleted, err := pg.DeleteTrafficFilterPreset(id, requestAuthSubject(r))
	if err != nil {
		writeTrafficPresetErr(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "traffic filter preset not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
