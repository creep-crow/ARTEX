package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

const (
	// HeaderArtexRedacted stamps HTTP export and archive responses with whether
	// default redaction was applied ("true") or explicitly opted out ("false").
	HeaderArtexRedacted = "X-Artex-Redacted"
)

// ExportRedactionAuditEntry is persisted as one JSON line in the durable
// export redaction audit log whenever an administrator opts out of redaction.
// Secret values are never stored; even the operator reason is defensively
// redacted before persistence.
type ExportRedactionAuditEntry struct {
	Timestamp  string   `json:"timestamp"`
	Actor      string   `json:"actor"`
	Operation  string   `json:"operation"`
	Format     string   `json:"format,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	TaskIDs    []string `json:"task_ids,omitempty"`
	FindingIDs []int64  `json:"finding_ids,omitempty"`
	Redacted   bool     `json:"redacted"`
	Reason     string   `json:"reason"`
	RemoteAddr string   `json:"remote_addr,omitempty"`
}

type exportRedactionDecision struct {
	Redacted bool
	Actor    string
	Reason   string
}

type exportRedactionRequest struct {
	Mode       string
	Reason     string
	Operation  string
	Format     string
	Scope      string
	TaskIDs    []string
	FindingIDs []int64
}

func (s *Server) exportAuditLogPath() string {
	base := ""
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		base = s.m.dir
	} else if strings.TrimSpace(s.skillDir) != "" {
		base = s.skillDir
	} else {
		base = os.TempDir()
	}
	return filepath.Join(base, "audit", "export-redaction-audit.jsonl")
}

// resolveExportRedaction validates the requested redaction mode ("", "on", or
// "off") and enforces server configuration, admin JWT authentication, and
// required audit justification before permitting an unredacted export/archive.
//
// Returns (decision, httpStatus, errMsg). When httpStatus != 0, the caller must
// write that error status and abort the export/archive immediately.
func (s *Server) resolveExportRedaction(r *http.Request, mode, reason string) (exportRedactionDecision, int, string) {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	switch normalized {
	case "", "on", "true", "1":
		return exportRedactionDecision{Redacted: true}, 0, ""
	case "off", "false", "0":
		if !s.allowUnredactedExports {
			return exportRedactionDecision{}, http.StatusForbidden, "unredacted export opt-out is disabled by server configuration"
		}
		actor, ok := verifyAdminJWT(extractToken(r), s.jwtKey)
		if !ok {
			return exportRedactionDecision{}, http.StatusForbidden, "valid administrator session is required to disable redaction"
		}
		trimmedReason := strings.TrimSpace(reason)
		if trimmedReason == "" {
			return exportRedactionDecision{}, http.StatusForbidden, "audit reason is required when disabling redaction"
		}
		return exportRedactionDecision{
			Redacted: false,
			Actor:    actor.Actor,
			Reason:   trimmedReason,
		}, 0, ""
	default:
		return exportRedactionDecision{}, http.StatusBadRequest, fmt.Sprintf("bad redaction mode: %s", mode)
	}
}

func sanitizeAuditReason(reason string) string {
	return traffic.DefaultExportRedactor().RedactText(strings.TrimSpace(reason))
}

// recordUnredactedAudit writes a durable, fsynced JSONL audit record before
// streaming or committing any unredacted export or archive. If persistence
// fails, the caller must fail closed and refuse to deliver the raw payload.
func (s *Server) recordUnredactedAudit(r *http.Request, dec exportRedactionDecision, req exportRedactionRequest) error {
	if dec.Redacted {
		return nil
	}
	safeReason := sanitizeAuditReason(dec.Reason)
	entry := ExportRedactionAuditEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Actor:      dec.Actor,
		Operation:  req.Operation,
		Format:     req.Format,
		Scope:      req.Scope,
		TaskIDs:    req.TaskIDs,
		FindingIDs: req.FindingIDs,
		Redacted:   false,
		Reason:     safeReason,
	}
	if r != nil {
		entry.RemoteAddr = r.RemoteAddr
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal redaction audit entry: %w", err)
	}
	raw = append(raw, '\n')

	auditPath := s.exportAuditLogPath()
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		return fmt.Errorf("create redaction audit dir: %w", err)
	}
	f, err := os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open redaction audit log: %w", err)
	}
	_, writeErr := f.Write(raw)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write redaction audit log: %w", err)
	}
	log.Printf("[redaction-audit] actor=%s op=%s format=%s scope=%s redacted=false reason=%q",
		entry.Actor, entry.Operation, entry.Format, entry.Scope, entry.Reason)
	return nil
}

func stampExportHeaders(w http.ResponseWriter, redacted bool) {
	w.Header().Set("Cache-Control", "no-store")
	if redacted {
		w.Header().Set(HeaderArtexRedacted, "true")
	} else {
		w.Header().Set(HeaderArtexRedacted, "false")
	}
}
