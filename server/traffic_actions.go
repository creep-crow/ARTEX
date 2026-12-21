package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// replayTraffic executes a single stateless HTTP request from either a captured
// exchange ID or edited raw request text. Requests route through Traffic.upstream
// when configured, enforce timeout and response-size limits, and block loopback
// or ARTEX control API targets unless allow_local is explicitly enabled.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	var req traffic.ReplayRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&req); err != nil {
		writeErr(w, 400, "请求体格式无效")
		return
	}
	if strings.TrimSpace(req.ExchangeID) == "" && strings.TrimSpace(req.RawRequest) == "" {
		writeErr(w, 400, "需要提供 exchange_id 或 raw_request")
		return
	}
	if strings.TrimSpace(req.ExchangeID) != "" && tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}

	// Block requests targeting ARTEX's own HTTP control API or traffic proxy
	// listener unless allow_local is explicitly enabled.
	var controlHosts []string
	if h := strings.TrimSpace(r.Host); h != "" {
		controlHosts = append(controlHosts, h)
	}
	if p := strings.TrimSpace(s.m.ProxyAddr()); p != "" {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "http://"), "https://")
		if p != "" {
			controlHosts = append(controlHosts, p)
		}
	}
	req.ControlHosts = controlHosts

	result, err := tr.Replay(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, traffic.ErrLocalTargetBlocked):
			writeErr(w, 403, err.Error())
		case errors.Is(err, traffic.ErrInvalidReplayRequest):
			writeErr(w, 400, err.Error())
		default:
			writeErr(w, 502, err.Error())
		}
		return
	}
	writeJSON(w, 200, result)
}

// exportTrafficHAR streams one or more captured exchanges as a HAR 1.2 JSON
// download, resolving spilled request/response bodies from the blob store.
func (s *Server) exportTrafficHAR(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1*1024*1024)).Decode(&req); err != nil {
		writeErr(w, 400, "请求体格式无效")
		return
	}
	ids, err := tr.ValidateExportIDs(req.IDs)
	if err != nil {
		switch {
		case errors.Is(err, traffic.ErrHARBatchTooLarge):
			writeErr(w, 400, err.Error())
		case errors.Is(err, traffic.ErrHARNoExchanges):
			writeErr(w, 404, err.Error())
		default:
			writeErr(w, 400, err.Error())
		}
		return
	}

	filename := fmt.Sprintf("artex-traffic-%s.har", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	if err := tr.ExportHAR(r.Context(), ids, w); err != nil {
		log.Printf("[traffic] 导出 HAR 失败（%d 条）：%v", len(ids), err)
	}
}
