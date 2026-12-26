package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqLen      int    `json:"req_len"`
	RespLen     int    `json:"resp_len"`
	ReqHead     string `json:"req_head"`
	ReqBody     []byte `json:"req_body,omitempty"`
	ReqBlob     string `json:"req_blob,omitempty"`
	RespHead    string `json:"resp_head"`
	RespBody    []byte `json:"resp_body,omitempty"`
	RespBlob    string `json:"resp_blob,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. It flushes pending writes
// and holds a shared read lock while reading SQLite and copying blobs, so each
// body and its index row come from one consistent point in time without
// blocking concurrent readers or live proxy enqueueing.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return 0, err
	}
	if err := t.Flush(); err != nil {
		return 0, err
	}
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, host := range unique {
		placeholders[i] = "?"
		args[i] = host
	}

	snapshot := ArchiveSnapshot{Version: 1}
	blobs := map[string]struct{}{}
	if err := func() error {
		t.wmu.RLock()
		defer t.wmu.RUnlock()
		rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,e.req_len,e.resp_len,e.path,
b.id IS NOT NULL,COALESCE(b.req_head,''),b.req_body,b.req_blob,COALESCE(b.resp_head,''),b.resp_body,b.resp_blob
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
WHERE e.host IN (`+strings.Join(placeholders, ",")+`) ORDER BY e.ts,e.id`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ArchiveExchange
			var legacyPath string
			var hasBody bool
			var reqBlob, respBlob sql.NullString
			if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
				&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath,
				&hasBody, &item.ReqHead, &item.ReqBody, &reqBlob, &item.RespHead, &item.RespBody, &respBlob); err != nil {
				return err
			}
			if !hasBody && strings.TrimSpace(legacyPath) != "" {
				req, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
				if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
					return readErr
				}
				resp, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "response.http"))
				if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
					return readErr
				}
				item.ReqHead, item.RespHead = string(req), string(resp)
			}
			item.ReqBlob, item.RespBlob = reqBlob.String, respBlob.String
			for _, hash := range []string{item.ReqBlob, item.RespBlob} {
				if hash != "" {
					blobs[hash] = struct{}{}
				}
			}
			snapshot.Exchanges = append(snapshot.Exchanges, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for hash := range blobs {
			source, err := t.blobPath(hash)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(source)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
				return err
			}
			snapshot.Blobs = append(snapshot.Blobs, hash)
		}
		return nil
	}(); err != nil {
		return 0, err
	}
	sort.Strings(snapshot.Blobs)
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	if t == nil {
		return 0, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != 1 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	// Validate checksums and write missing blobs atomically before acquiring
	// t.wmu so heavy archive I/O does not hold the exclusive store lock.
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return 0, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		data, err := os.ReadFile(filepath.Join(dir, "blobs", hash+".bin"))
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		blobDir := filepath.Join(t.dir, "_blobs", "sha256", hash[:2])
		destination := filepath.Join(blobDir, hash+".bin")
		if _, err := os.Stat(destination); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(blobDir, 0o755); err != nil {
				return 0, err
			}
			if err := writeBlobFile(blobDir, destination, data); err != nil {
				return 0, err
			}
		}
	}
	_ = t.Flush()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// Re-ensure each blob is present under t.wmu in case a concurrent gcBlobs
	// swept an unreferenced blob in the brief window before acquiring the lock.
	for _, hash := range snapshot.Blobs {
		blobDir := filepath.Join(t.dir, "_blobs", "sha256", hash[:2])
		destination := filepath.Join(blobDir, hash+".bin")
		if _, err := os.Stat(destination); errors.Is(err, os.ErrNotExist) {
			data, err := os.ReadFile(filepath.Join(dir, "blobs", hash+".bin"))
			if err != nil {
				return 0, err
			}
			if err := os.MkdirAll(blobDir, 0o755); err != nil {
				return 0, err
			}
			if err := writeBlobFile(blobDir, destination, data); err != nil {
				return 0, err
			}
		}
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var imported int64
	for _, item := range snapshot.Exchanges {
		res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
			item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
		if err != nil {
			return imported, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
			item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
			return imported, err
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
					return imported, err
				}
			}
		}
		if t.fts {
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			content := strings.Join([]string{item.URL, item.ReqHead, string(item.ReqBody), item.RespHead, string(item.RespBody)}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
				return imported, err
			}
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	return imported, nil
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}
