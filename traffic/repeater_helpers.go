package traffic

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ReassembledRequest holds a captured HTTP request with any spilled blob body
// reassembled up to maxBodyBytes.
type ReassembledRequest struct {
	ID        string
	Host      string
	Method    string
	URL       string
	Raw       string
	Truncated bool
	TotalBody int64
}

// ManualExchangeInput carries a manually replayed HTTP exchange to be recorded
// into the Traffic SQLite store.
type ManualExchangeInput struct {
	Method     string
	URL        string
	Host       string
	Status     int
	ReqCT      string
	RespCT     string
	ReqHead    string
	ReqBody    []byte
	RespHead   string
	RespBody   []byte
	RecordedAt time.Time
}

// UpstreamProxy returns the currently configured global egress proxy URL, or nil
// when direct dialing is active.
func (t *Traffic) UpstreamProxy() *url.URL {
	if t == nil {
		return nil
	}
	u := t.upstream.Load()
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

// RecordManualExchange persists a manually replayed HTTP exchange synchronously
// into the Traffic index and returns the generated exchange ID.
func (t *Traffic) RecordManualExchange(in ManualExchangeInput) (string, error) {
	if t == nil {
		return "", errors.New("traffic disabled")
	}
	now := in.RecordedAt
	if now.IsZero() {
		now = time.Now()
	}
	n := t.seq.Add(1)
	id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)

	host := strings.TrimSpace(in.Host)
	rawURL := strings.TrimSpace(in.URL)
	var tmpl string
	if parsed, err := url.Parse(rawURL); err == nil {
		if host == "" {
			host = parsed.Hostname()
		}
		tmpl = db.TemplatePath(parsed.EscapedPath())
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}

	reqBody := bytes.Clone(in.ReqBody)
	respBody := bytes.Clone(in.RespBody)
	approx := int64(len(reqBody) + len(respBody) + len(in.ReqHead) + len(in.RespHead) + len(rawURL))
	if approx <= 0 {
		approx = 1
	}

	rec := pendingRecord{
		id:          id,
		ts:          now.Unix(),
		host:        host,
		method:      method,
		tmpl:        tmpl,
		url:         rawURL,
		status:      in.Status,
		reqCT:       strings.TrimSpace(in.ReqCT),
		respCT:      strings.TrimSpace(in.RespCT),
		reqHead:     in.ReqHead,
		respHead:    in.RespHead,
		reqBody:     reqBody,
		respBody:    respBody,
		approxBytes: approx,
	}
	if _, err := t.writeBatch([]pendingRecord{rec}); err != nil {
		return "", err
	}
	return id, nil
}

// GetReassembledRequest loads a captured exchange's request, reassembling any
// spilled request blob (@blob sha256:<hash>) up to maxBodyBytes.
func (t *Traffic) GetReassembledRequest(id string, maxBodyBytes int64) (*ReassembledRequest, error) {
	if t == nil {
		return nil, errors.New("traffic disabled")
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 1 << 20
	}
	_ = t.Flush()

	var (
		host, method, rawURL, rel string
		reqHead                   string
		reqBody                   []byte
		reqBlob                   sql.NullString
		reqLen                    int64
	)
	err := t.db.QueryRow(`
SELECT e.host, e.method, e.url, COALESCE(e.path,''), e.req_len,
       COALESCE(b.req_head,''), b.req_body, b.req_blob
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.id = ?`, id).
		Scan(&host, &method, &rawURL, &rel, &reqLen, &reqHead, &reqBody, &reqBlob)
	if err != nil {
		return nil, err
	}

	// Legacy on-disk exchange fallback.
	if reqHead == "" && strings.TrimSpace(rel) != "" {
		rb, rerr := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
		if rerr != nil {
			return nil, rerr
		}
		raw := string(rb)
		truncated := false
		if int64(len(rb)) > maxBodyBytes {
			raw = string(rb[:maxBodyBytes])
			truncated = true
		}
		return &ReassembledRequest{
			ID:        id,
			Host:      host,
			Method:    method,
			URL:       rawURL,
			Raw:       raw,
			Truncated: truncated,
			TotalBody: reqLen,
		}, nil
	}

	bodyBytes := reqBody
	truncated := false
	if reqBlob.Valid && strings.TrimSpace(reqBlob.String) != "" {
		f, size, berr := t.Blob(strings.TrimSpace(reqBlob.String))
		if berr == nil {
			defer f.Close()
			if size > reqLen {
				reqLen = size
			}
			limited, rerr := io.ReadAll(io.LimitReader(f, maxBodyBytes+1))
			if rerr == nil {
				if int64(len(limited)) > maxBodyBytes {
					bodyBytes = limited[:maxBodyBytes]
					truncated = true
				} else {
					bodyBytes = limited
				}
			}
		}
	} else if int64(len(bodyBytes)) > maxBodyBytes {
		bodyBytes = bodyBytes[:maxBodyBytes]
		truncated = true
	}

	var b strings.Builder
	b.WriteString(strings.TrimRight(reqHead, "\r\n"))
	b.WriteString("\r\n\r\n")
	if len(bodyBytes) > 0 {
		b.Write(bodyBytes)
	}
	return &ReassembledRequest{
		ID:        id,
		Host:      host,
		Method:    method,
		URL:       rawURL,
		Raw:       b.String(),
		Truncated: truncated,
		TotalBody: reqLen,
	}, nil
}
