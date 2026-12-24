package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	exportAuditLogFilename = "export-redaction-audit.jsonl"
)

// removeLegacyExportAuditFile is overridable in tests to simulate source
// removal failures after appending to an existing isolated audit log.
var removeLegacyExportAuditFile = os.Remove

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

func validateIsolatedAuditDir(auditDir, dataDir string) (string, error) {
	trimmedAudit := strings.TrimSpace(auditDir)
	if trimmedAudit == "" {
		return "", errors.New("empty export audit directory")
	}
	trimmedData := strings.TrimSpace(dataDir)
	if trimmedData == "" {
		trimmedData = "."
	}
	absDataDir, err := filepath.Abs(trimmedData)
	if err != nil {
		return "", fmt.Errorf("resolve workspace directory %q: %w", dataDir, err)
	}
	realDataDir, err := resolveRealDir(absDataDir)
	if err != nil {
		return "", fmt.Errorf("resolve real workspace directory %s: %w", absDataDir, err)
	}
	realAuditDir, err := resolveRealDir(trimmedAudit)
	if err != nil {
		return "", fmt.Errorf("resolve real export audit directory %s: %w", trimmedAudit, err)
	}
	if isSameOrWithinDir(realAuditDir, realDataDir) {
		return "", fmt.Errorf("export audit directory %s resolves inside workspace directory %s (configure an isolated directory outside the workspace)", realAuditDir, realDataDir)
	}
	return realAuditDir, nil
}

// SetAuditDir configures the isolated directory used for export redaction audit
// logs. It validates that dir resolves outside the workspace directory (s.m.dir)
// and fails closed if misconfigured.
func (s *Server) SetAuditDir(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return errors.New("export audit directory must not be empty")
	}
	var resolved string
	var err error
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		resolved, err = validateIsolatedAuditDir(trimmed, s.m.dir)
	} else {
		resolved, err = resolveRealDir(trimmed)
	}
	if err != nil {
		return err
	}
	s.auditMu.Lock()
	s.auditDir = resolved
	s.auditMu.Unlock()
	return nil
}

func (s *Server) resolveExportAuditLogPathLocked() (string, error) {
	auditDir := strings.TrimSpace(s.auditDir)
	workDir := ""
	if s.m != nil {
		workDir = strings.TrimSpace(s.m.dir)
	}
	if auditDir == "" {
		if workDir != "" {
			realWorkDir, err := resolveRealDir(workDir)
			if err != nil {
				return "", fmt.Errorf("resolve workspace directory %q: %w", workDir, err)
			}
			auditDir = filepath.Join(filepath.Dir(realWorkDir), filepath.Base(realWorkDir)+"-audit")
		} else {
			auditDir = filepath.Join(os.TempDir(), "artex-audit")
		}
	}
	var resolvedDir string
	var err error
	if workDir != "" {
		resolvedDir, err = validateIsolatedAuditDir(auditDir, workDir)
	} else {
		resolvedDir, err = resolveRealDir(auditDir)
	}
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedDir, exportAuditLogFilename), nil
}

func (s *Server) exportAuditLogPath() string {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p, err := s.resolveExportAuditLogPathLocked()
	if err != nil {
		return ""
	}
	return p
}

// MigrateLegacyExportAuditLog moves or appends any leftover legacy
// <dataDir>/audit/export-redaction-audit.jsonl out of the browsable workspace
// into the isolated auditDir without overwriting prior isolated audit entries.
//
//   - Empty dataDir: normalized to "." to match Manager's workspace resolution.
//   - Fresh install (no legacy file): no-op, creates nothing.
//   - Symlink / non-regular legacy path: fails closed without following it.
//   - Unsafe target (auditDir resolves to dataDir or any subdirectory inside
//     dataDir, including through symlinks): fails closed and preserves source.
//   - Target absent: writes legacy contents to auditDir/export-redaction-audit.jsonl
//     (mode 0600) and removes the legacy workspace copy.
//   - Target exists: appends legacy contents (preserving prior lines, ensuring
//     newline separation and mode 0600) and removes the legacy workspace copy.
func MigrateLegacyExportAuditLog(auditDir, dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "."
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolve workspace directory %q: %w", dataDir, err)
	}
	legacyDir := filepath.Join(absDataDir, "audit")
	dirInfo, err := os.Lstat(legacyDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat legacy export audit dir %s: %w", legacyDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("legacy export audit dir %s is a symlink (refusing to follow)", legacyDir)
	}
	if !dirInfo.IsDir() {
		// Regular file named "audit" in workspace is not a legacy audit directory.
		return nil
	}

	legacy := filepath.Join(legacyDir, exportAuditLogFilename)
	info, err := os.Lstat(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat legacy export audit log %s: %w", legacy, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("legacy export audit log %s is not a regular file (mode %s)", legacy, info.Mode())
	}

	realAuditDir, err := validateIsolatedAuditDir(auditDir, absDataDir)
	if err != nil {
		return fmt.Errorf("migrate legacy export audit log %s: %w", legacy, err)
	}

	realDataDir, err := resolveRealDir(absDataDir)
	if err != nil {
		return fmt.Errorf("resolve real workspace directory %s: %w", absDataDir, err)
	}
	realLegacy := filepath.Join(realDataDir, "audit", exportAuditLogFilename)
	data, err := os.ReadFile(realLegacy)
	if err != nil {
		return fmt.Errorf("read legacy export audit log %s: %w", realLegacy, err)
	}

	if err := os.MkdirAll(realAuditDir, 0o700); err != nil {
		return fmt.Errorf("create isolated export audit dir %s: %w", realAuditDir, err)
	}

	normalizedLegacy := make([]byte, len(data))
	copy(normalizedLegacy, data)
	if len(normalizedLegacy) > 0 && normalizedLegacy[len(normalizedLegacy)-1] != '\n' {
		normalizedLegacy = append(normalizedLegacy, '\n')
	}

	destPath := filepath.Join(realAuditDir, exportAuditLogFilename)
	destExisted := false
	destOrigSize := int64(0)
	destNeedsLeadingNewline := false
	alreadyMigrated := false
	destInfo, err := os.Lstat(destPath)
	if err == nil {
		if !destInfo.Mode().IsRegular() {
			return fmt.Errorf("isolated export audit log %s is not a regular file (mode %s)", destPath, destInfo.Mode())
		}
		destExisted = true
		destOrigSize = destInfo.Size()
		if destOrigSize > 0 && len(normalizedLegacy) > 0 {
			matched, err := fileEndsWithLineBlock(destPath, normalizedLegacy)
			if err != nil {
				return fmt.Errorf("inspect isolated export audit log %s: %w", destPath, err)
			}
			if matched {
				alreadyMigrated = true
			} else {
				needsNL, err := fileNeedsTrailingNewline(destPath)
				if err != nil {
					return fmt.Errorf("inspect isolated export audit log %s: %w", destPath, err)
				}
				destNeedsLeadingNewline = needsNL
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat isolated export audit log %s: %w", destPath, err)
	}

	if alreadyMigrated {
		if err := os.Chmod(destPath, 0o600); err != nil {
			return fmt.Errorf("chmod isolated export audit log %s: %w", destPath, err)
		}
	} else if len(normalizedLegacy) > 0 || !destExisted {
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open isolated export audit log %s: %w", destPath, err)
		}
		var payload []byte
		if destNeedsLeadingNewline {
			payload = append(payload, '\n')
		}
		payload = append(payload, normalizedLegacy...)
		var writeErr, syncErr, chmodErr error
		if len(payload) > 0 {
			_, writeErr = f.Write(payload)
		}
		if writeErr == nil {
			chmodErr = f.Chmod(0o600)
		}
		if writeErr == nil && chmodErr == nil {
			syncErr = f.Sync()
		}
		closeErr := f.Close()
		if err := errors.Join(writeErr, chmodErr, syncErr, closeErr); err != nil {
			if !destExisted {
				_ = os.Remove(destPath)
			} else {
				_ = os.Truncate(destPath, destOrigSize)
			}
			return fmt.Errorf("write migrated export audit log %s: %w", destPath, err)
		}
	}

	if err := removeLegacyExportAuditFile(realLegacy); err != nil {
		if !destExisted {
			_ = os.Remove(destPath)
		}
		return fmt.Errorf("remove legacy export audit log %s after migration: %w", realLegacy, err)
	}
	_ = os.Remove(filepath.Dir(realLegacy)) // tidy up empty workspace audit/ dir if nothing else remains
	log.Printf("[audit] 历史导出脱敏审计日志已从 %s 迁移到 %s（移出可浏览工作区）", realLegacy, destPath)
	return nil
}

// fileEndsWithLineBlock reports whether the regular file at path already ends
// with block aligned on a line boundary (either the entire file equals block,
// or the file ends with "\n" + block). Used to make legacy audit log migration
// idempotent across retries when a prior attempt synced the append but failed
// before removing the legacy source file.
func fileEndsWithLineBlock(path string, block []byte) (bool, error) {
	if len(block) == 0 {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	size := info.Size()
	blockLen := int64(len(block))
	if size < blockLen {
		return false, nil
	}
	if size == blockLen {
		buf := make([]byte, blockLen)
		if _, err := io.ReadFull(f, buf); err != nil {
			return false, err
		}
		return bytes.Equal(buf, block), nil
	}
	// File is larger than block: require a preceding newline so partial line
	// suffixes cannot produce a false positive.
	if _, err := f.Seek(-(blockLen + 1), io.SeekEnd); err != nil {
		return false, err
	}
	buf := make([]byte, blockLen+1)
	if _, err := io.ReadFull(f, buf); err != nil {
		return false, err
	}
	return buf[0] == '\n' && bytes.Equal(buf[1:], block), nil
}

func fileNeedsTrailingNewline(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if _, err := f.Seek(-1, io.SeekEnd); err != nil {
		return false, err
	}
	var b [1]byte
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return false, err
	}
	return b[0] != '\n', nil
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
		actor, ok := s.verifyAdminActor(r)
		if !ok {
			return exportRedactionDecision{}, http.StatusForbidden, "valid administrator session is required to disable redaction"
		}
		trimmedReason := strings.TrimSpace(reason)
		if trimmedReason == "" {
			return exportRedactionDecision{}, http.StatusForbidden, "audit reason is required when disabling redaction"
		}
		return exportRedactionDecision{
			Redacted: false,
			Actor:    actor.Label(),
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

	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	auditPath, err := s.resolveExportAuditLogPathLocked()
	if err != nil {
		return fmt.Errorf("resolve redaction audit log path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		return fmt.Errorf("create redaction audit dir: %w", err)
	}
	if info, err := os.Lstat(auditPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("open redaction audit log: %s is not a regular file (mode %s)", auditPath, info.Mode())
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat redaction audit log: %w", err)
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
