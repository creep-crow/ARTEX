package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// exportTrafficHAR streams one or more captured exchanges as a redacted HAR 1.2
// JSON download, resolving spilled request/response bodies from the blob store.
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
