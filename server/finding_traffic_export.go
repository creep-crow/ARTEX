package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
)

type findingZipManifest struct {
	db.FindingTrafficBinding
	Redacted               bool   `json:"redacted"`
	RequestBodyOmitted     bool   `json:"request_body_omitted,omitempty"`
	RequestBodyOmitReason  string `json:"request_body_omit_reason,omitempty"`
	ResponseBodyOmitted    bool   `json:"response_body_omitted,omitempty"`
	ResponseBodyOmitReason string `json:"response_body_omit_reason,omitempty"`
}

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time, redacted bool) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now, redacted); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time, redacted bool) error {
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	redactor := traffic.DefaultExportRedactor()
	if !redacted {
		redactor = traffic.NoopExportRedactor()
	}
	opts := report.ExportOptions{Redact: redacted}
	used := map[string]int{}
	for _, f := range findings {
		if f == nil {
			continue
		}
		base := report.FindingFilename(f)
		name := base
		if n := used[base]; n > 0 {
			name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n+1)
		}
		used[base]++
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, report.SingleFindingMarkdownWithOptions(f, now, opts)); err != nil {
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			manifest := findingZipManifest{
				FindingTrafficBinding: redactor.RedactTrafficBinding(b),
				Redacted:              redacted,
			}

			type preparedSide struct {
				side       string
				head       string
				body       []byte
				omitted    bool
				omitReason string
			}
			var sides []preparedSide
			for _, side := range []string{"request", "response"} {
				ps, err := func() (preparedSide, error) {
					body, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return preparedSide{}, err
					}
					defer body.Close()
					rawHead := b.Snapshot.ReqHead
					mimeType := traffic.ExtractHTTPContentType(b.Snapshot.ReqHead)
					if side == "response" {
						rawHead = b.Snapshot.RespHead
						mimeType = strings.TrimSpace(b.Snapshot.ContentType)
						if mimeType == "" {
							mimeType = traffic.ExtractHTTPContentType(b.Snapshot.RespHead)
						}
					}
					head := redactor.RedactHTTPHead(rawHead, side == "request")
					if !redacted {
						rawBody, err := io.ReadAll(body)
						if err != nil {
							return preparedSide{}, err
						}
						return preparedSide{side: side, head: head, body: rawBody}, nil
					}
					res, err := redactor.RedactStream(body, mimeType)
					if err != nil {
						return preparedSide{}, err
					}
					if res.Omitted {
						return preparedSide{
							side:       side,
							head:       head,
							omitted:    true,
							omitReason: res.OmitReason,
						}, nil
					}
					redactedBody, err := io.ReadAll(res.Reader)
					if err != nil {
						return preparedSide{}, err
					}
					return preparedSide{side: side, head: head, body: redactedBody}, nil
				}()
				if err != nil {
					return err
				}
				if ps.omitted {
					if side == "request" {
						manifest.RequestBodyOmitted = true
						manifest.RequestBodyOmitReason = ps.omitReason
					} else {
						manifest.ResponseBodyOmitted = true
						manifest.ResponseBodyOmitReason = ps.omitReason
					}
				}
				sides = append(sides, ps)
			}

			mw, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			if err = json.NewEncoder(mw).Encode(manifest); err != nil {
				return err
			}

			for _, ps := range sides {
				hw, err := zw.Create(prefix + ps.side + ".http")
				if err != nil {
					return err
				}
				if _, err = io.WriteString(hw, strings.TrimRight(ps.head, "\r\n")+"\n\n"); err != nil {
					return err
				}
				var payload []byte
				if ps.omitted {
					payload = []byte(fmt.Sprintf("[BODY OMITTED: %s]\n", ps.omitReason))
				} else {
					payload = ps.body
				}
				if _, err = io.Copy(hw, bytes.NewReader(payload)); err != nil {
					return err
				}

				bw, err := zw.Create(prefix + ps.side + ".bin")
				if err != nil {
					return err
				}
				if _, err = io.Copy(bw, bytes.NewReader(payload)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time, redacted bool) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now, redacted)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
