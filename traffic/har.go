package traffic

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxHARExportBatch caps how many exchanges a single HAR export request can
// include so unbounded exports cannot monopolize server resources.
const MaxHARExportBatch = 200

// ErrHARBatchTooLarge is returned when an export request exceeds MaxHARExportBatch.
var ErrHARBatchTooLarge = fmt.Errorf("单次最多导出 %d 条流量", MaxHARExportBatch)

// ErrHARNoExchanges is returned when none of the requested IDs exist.
var ErrHARNoExchanges = errors.New("未找到可导出的流量记录")

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ValidateExportIDs deduplicates, trims, enforces the batch cap, and verifies
// that at least one requested exchange exists before HTTP response headers are
// committed for streaming.
func (t *Traffic) ValidateExportIDs(ids []string) ([]string, error) {
	if t == nil {
		return nil, errors.New("流量存储不可用")
	}
	seen := make(map[string]struct{}, len(ids))
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return nil, errors.New("请选择至少一条流量记录")
	}
	if len(clean) > MaxHARExportBatch {
		return nil, ErrHARBatchTooLarge
	}

	existing := make([]string, 0, len(clean))
	for _, id := range clean {
		var found string
		err := t.db.QueryRow(`SELECT id FROM exchanges WHERE id=?`, id).Scan(&found)
		if err == nil {
			existing = append(existing, found)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if len(existing) == 0 {
		return nil, ErrHARNoExchanges
	}
	return existing, nil
}

// ExportHAR streams a HAR 1.2 JSON document for the given exchange IDs directly
// into w. Oversized bodies are streamed from the blob store via Traffic.Blob so
// large multi-exchange exports stay within bounded memory.
func (t *Traffic) ExportHAR(ctx context.Context, ids []string, w io.Writer) error {
	if t == nil {
		return errors.New("流量存储不可用")
	}
	bw := bufio.NewWriterSize(w, 64*1024)
	if _, err := bw.WriteString(`{"log":{"version":"1.2","creator":{"name":"ARTEX","version":"1.0"},"entries":[`); err != nil {
		return err
	}
	written := 0
	omittedBodies := 0
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if written > 0 {
			if err := bw.WriteByte(','); err != nil {
				return err
			}
		}
		ok, omitted, err := t.writeHAREntry(bw, id)
		if err != nil {
			return err
		}
		if ok {
			written++
			omittedBodies += omitted
		}
	}
	if omittedBodies > 0 {
		if err := bw.WriteByte(']'); err != nil {
			return err
		}
		summary := fmt.Sprintf(
			"Default redaction omitted %d body(ies) that exceeded the %d-byte safe redaction limit or could not be reliably parsed; see entry comments for details.",
			omittedBodies, MaxRedactBodyBytes,
		)
		if err := writeJSONField(bw, `,"comment":`, summary); err != nil {
			return err
		}
		if _, err := bw.WriteString(`}}`); err != nil {
			return err
		}
	} else {
		if _, err := bw.WriteString(`]}}`); err != nil {
			return err
		}
	}
	return bw.Flush()
}

type harExchangeSource struct {
	meta         ExchangeMeta
	reqLen       int64
	respLen      int64
	reqHead      string
	respHead     string
	reqReader    io.Reader
	respReader   io.Reader
	reqPreview   []byte
	respPreview  []byte
	closers      []io.Closer
}

func (s *harExchangeSource) close() {
	for _, c := range s.closers {
		_ = c.Close()
	}
}

// openHARExchange acquires t.wmu only long enough to read index/body rows and
// open any spilled blob file handles, avoiding holding the write lock across
// network streaming.
func (t *Traffic) openHARExchange(id string) (*harExchangeSource, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()

	src := &harExchangeSource{}
	var legacy string
	err := t.db.QueryRow(
		`SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path FROM exchanges WHERE id=?`,
		id,
	).Scan(
		&src.meta.ID, &src.meta.TS, &src.meta.Host, &src.meta.Method,
		&src.meta.URLTemplate, &src.meta.URL, &src.meta.Status,
		&src.meta.ContentType, &src.reqLen, &src.respLen, &legacy,
	)
	if err != nil {
		return nil, err
	}

	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(
		`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`,
		id,
	).Scan(&src.reqHead, &reqBody, &reqBlob, &src.respHead, &respBody, &respBlob)

	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacy) != "" {
		if !filepath.IsLocal(legacy) {
			return nil, errors.New("旧流量路径无效")
		}
		rf, rerr := os.Open(filepath.Join(t.dir, legacy, "request.http"))
		if rerr != nil {
			return nil, rerr
		}
		src.closers = append(src.closers, rf)
		pf, perr := os.Open(filepath.Join(t.dir, legacy, "response.http"))
		if perr != nil {
			src.close()
			return nil, perr
		}
		src.closers = append(src.closers, pf)

		src.reqHead, src.reqReader, rerr = splitLegacyEvidence(rf)
		if rerr != nil {
			src.close()
			return nil, rerr
		}
		src.respHead, src.respReader, perr = splitLegacyEvidence(pf)
		if perr != nil {
			src.close()
			return nil, perr
		}
		return src, nil
	}
	if err != nil {
		return nil, err
	}

	src.reqPreview = reqBody
	src.respPreview = respBody
	src.reqReader = bytes.NewReader(reqBody)
	src.respReader = bytes.NewReader(respBody)

	if reqBlob.Valid && reqBlob.String != "" {
		f, sz, berr := t.Blob(reqBlob.String)
		if berr != nil {
			src.close()
			return nil, berr
		}
		src.closers = append(src.closers, f)
		src.reqReader = f
		if sz > 0 {
			src.reqLen = sz
		}
	}
	if respBlob.Valid && respBlob.String != "" {
		f, sz, berr := t.Blob(respBlob.String)
		if berr != nil {
			src.close()
			return nil, berr
		}
		src.closers = append(src.closers, f)
		src.respReader = f
		if sz > 0 {
			src.respLen = sz
		}
	}
	return src, nil
}

func (t *Traffic) writeHAREntry(bw *bufio.Writer, id string) (bool, int, error) {
	src, err := t.openHARExchange(id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	defer src.close()

	reqURL := RedactURL(src.meta.URL)
	reqHTTPVer, reqHeaders := parseHARHead(src.reqHead, true, reqURL, src.meta.Host)
	respHTTPVer, respHeaders := parseHARHead(src.respHead, false, "", "")

	reqHeaders = redactHARHeaders(reqHeaders)
	respHeaders = redactHARHeaders(respHeaders)

	reqCookies := parseRequestCookies(reqHeaders)
	respCookies := parseResponseCookies(respHeaders)
	queryParams := parseQueryParams(reqURL)

	reqMime := headerValue(reqHeaders, "content-type")
	respMime := src.meta.ContentType
	if respMime == "" {
		respMime = headerValue(respHeaders, "content-type")
	}
	if respMime == "" {
		respMime = "application/octet-stream"
	}

	redirectURL := ""
	if src.meta.Status >= 300 && src.meta.Status < 400 {
		redirectURL = RedactURL(headerValue(respHeaders, "location"))
	}

	var entryComments []string
	omittedCount := 0

	reqBinary := src.reqLen > 0 && isBinaryBody(reqMime, src.reqPreview)
	reqReader := src.reqReader
	reqBodySize := src.reqLen
	reqOmitted := false
	reqOmitComment := ""
	if src.reqLen > 0 && !reqBinary {
		redactedRes, rerr := RedactStream(src.reqReader, reqMime)
		if rerr != nil {
			return false, 0, rerr
		}
		if redactedRes.Omitted {
			reqOmitted = true
			reqOmitComment = "Body omitted from redacted HAR export: " + redactedRes.OmitReason
			entryComments = append(entryComments, "request "+reqOmitComment)
			omittedCount++
		} else {
			reqReader = redactedRes.Reader
			reqBodySize = redactedRes.Size
		}
	}

	respBinary := src.respLen > 0 && isBinaryBody(respMime, src.respPreview)
	respReader := src.respReader
	respBodySize := src.respLen
	respOmitted := false
	respOmitComment := ""
	if src.respLen > 0 && !respBinary {
		redactedRes, rerr := RedactStream(src.respReader, respMime)
		if rerr != nil {
			return false, 0, rerr
		}
		if redactedRes.Omitted {
			respOmitted = true
			respOmitComment = "Body omitted from redacted HAR export: " + redactedRes.OmitReason
			entryComments = append(entryComments, "response "+respOmitComment)
			omittedCount++
		} else {
			respReader = redactedRes.Reader
			respBodySize = redactedRes.Size
		}
	}

	started := time.Unix(src.meta.TS, 0).UTC().Format(time.RFC3339)

	// Entry prefix + request object
	if err := writeJSONField(bw, `{"startedDateTime":`, started); err != nil {
		return false, 0, err
	}
	if _, err := bw.WriteString(`,"time":0,"request":{`); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `"method":`, src.meta.Method); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"url":`, reqURL); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"httpVersion":`, reqHTTPVer); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"cookies":`, reqCookies); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"headers":`, reqHeaders); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"queryString":`, queryParams); err != nil {
		return false, 0, err
	}
	if _, err := fmt.Fprintf(bw, `,"headersSize":%d,"bodySize":%d`, len(src.reqHead), reqBodySize); err != nil {
		return false, 0, err
	}

	if src.reqLen > 0 {
		if _, err := bw.WriteString(`,"postData":{`); err != nil {
			return false, 0, err
		}
		if err := writeJSONField(bw, `"mimeType":`, reqMime); err != nil {
			return false, 0, err
		}
		if reqOmitted {
			if _, err := bw.WriteString(`,"text":""`); err != nil {
				return false, 0, err
			}
			if err := writeJSONField(bw, `,"comment":`, reqOmitComment); err != nil {
				return false, 0, err
			}
		} else {
			if _, err := bw.WriteString(`,"text":`); err != nil {
				return false, 0, err
			}
			if reqBinary {
				if err := writeJSONBase64Reader(bw, reqReader); err != nil {
					return false, 0, err
				}
			} else {
				if err := writeJSONStringReader(bw, reqReader); err != nil {
					return false, 0, err
				}
			}
		}
		if err := bw.WriteByte('}'); err != nil {
			return false, 0, err
		}
	}

	// Close request, open response
	statusText := http.StatusText(src.meta.Status)
	if _, err := fmt.Fprintf(bw, `},"response":{"status":%d`, src.meta.Status); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"statusText":`, statusText); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"httpVersion":`, respHTTPVer); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"cookies":`, respCookies); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"headers":`, respHeaders); err != nil {
		return false, 0, err
	}

	// Response content (streamed)
	if _, err := fmt.Fprintf(bw, `,"content":{"size":%d`, respBodySize); err != nil {
		return false, 0, err
	}
	if err := writeJSONField(bw, `,"mimeType":`, respMime); err != nil {
		return false, 0, err
	}
	if respOmitted {
		if err := writeJSONField(bw, `,"comment":`, respOmitComment); err != nil {
			return false, 0, err
		}
	} else if respBinary {
		if _, err := bw.WriteString(`,"encoding":"base64","text":`); err != nil {
			return false, 0, err
		}
		if err := writeJSONBase64Reader(bw, respReader); err != nil {
			return false, 0, err
		}
	} else {
		if _, err := bw.WriteString(`,"text":`); err != nil {
			return false, 0, err
		}
		if err := writeJSONStringReader(bw, respReader); err != nil {
			return false, 0, err
		}
	}
	if err := bw.WriteByte('}'); err != nil {
		return false, 0, err
	}

	if err := writeJSONField(bw, `,"redirectURL":`, redirectURL); err != nil {
		return false, 0, err
	}
	if _, err := fmt.Fprintf(bw, `,"headersSize":%d,"bodySize":%d},"cache":{},"timings":{"send":0,"wait":0,"receive":0}`, len(src.respHead), respBodySize); err != nil {
		return false, 0, err
	}
	if len(entryComments) > 0 {
		if err := writeJSONField(bw, `,"comment":`, strings.Join(entryComments, "; ")); err != nil {
			return false, 0, err
		}
	}
	if err := bw.WriteByte('}'); err != nil {
		return false, 0, err
	}
	return true, omittedCount, nil
}

func writeJSONField(bw *bufio.Writer, prefix string, v any) error {
	if _, err := bw.WriteString(prefix); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = bw.Write(b)
	return err
}

func writeJSONBase64Reader(bw *bufio.Writer, r io.Reader) error {
	if err := bw.WriteByte('"'); err != nil {
		return err
	}
	enc := base64.NewEncoder(base64.StdEncoding, bw)
	if _, err := io.Copy(enc, r); err != nil {
		_ = enc.Close()
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return bw.WriteByte('"')
}

func parseHARHead(head string, isReq bool, rawURL, fallbackHost string) (string, []harNameValue) {
	httpVer := "HTTP/1.1"
	headers := make([]harNameValue, 0)
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")
	if len(lines) > 0 {
		fields := strings.Fields(strings.TrimSpace(lines[0]))
		if isReq && len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[2]), "HTTP/") {
			httpVer = fields[2]
		} else if !isReq && len(fields) >= 1 && strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
			httpVer = fields[0]
		}
	}
	hasHost := false
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "host") {
			hasHost = true
		}
		headers = append(headers, harNameValue{Name: name, Value: val})
	}
	if isReq && !hasHost {
		host := fallbackHost
		if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
			host = u.Host
		}
		if host != "" {
			headers = append([]harNameValue{{Name: "Host", Value: host}}, headers...)
		}
	}
	return httpVer, headers
}

func headerValue(headers []harNameValue, lowerName string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, lowerName) {
			return h.Value
		}
	}
	return ""
}

func parseQueryParams(rawURL string) []harNameValue {
	out := make([]harNameValue, 0)
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return out
	}
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		dk, err1 := url.QueryUnescape(k)
		if err1 != nil {
			dk = k
		}
		dv := ""
		if hasEq {
			if un, err2 := url.QueryUnescape(v); err2 == nil {
				dv = un
			} else {
				dv = v
			}
		}
		out = append(out, harNameValue{Name: dk, Value: dv})
	}
	return out
}

func parseRequestCookies(headers []harNameValue) []harNameValue {
	out := make([]harNameValue, 0)
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "cookie") {
			continue
		}
		for _, pair := range strings.Split(h.Value, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			k = strings.TrimSpace(k)
			if k != "" {
				out = append(out, harNameValue{Name: k, Value: strings.TrimSpace(v)})
			}
		}
	}
	return out
}

func redactHARHeaders(headers []harNameValue) []harNameValue {
	out := make([]harNameValue, len(headers))
	for i, h := range headers {
		out[i] = harNameValue{
			Name:  h.Name,
			Value: RedactHeaderValue(h.Name, h.Value),
		}
	}
	return out
}

func parseResponseCookies(headers []harNameValue) []harNameValue {
	out := make([]harNameValue, 0)
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "set-cookie") {
			continue
		}
		first, _, _ := strings.Cut(h.Value, ";")
		k, v, hasEq := strings.Cut(strings.TrimSpace(first), "=")
		k = strings.TrimSpace(k)
		if hasEq && k != "" {
			out = append(out, harNameValue{Name: k, Value: strings.TrimSpace(v)})
		}
	}
	return out
}

// writeJSONStringReader streams the bytes from r as a JSON string literal
// (including surrounding quotes) directly into w without buffering the entire
// payload in memory. Invalid UTF-8 sequences are replaced with U+FFFD.
func writeJSONStringReader(w *bufio.Writer, r io.Reader) error {
	if err := w.WriteByte('"'); err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	var carry []byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if len(carry) > 0 {
				chunk = append(carry, chunk...)
				carry = nil
			}
			// Keep up to 3 trailing bytes if they form an incomplete UTF-8 rune
			// and we haven't reached EOF yet.
			if rerr == nil {
				tail := trailingIncompleteUTF8(chunk)
				if tail > 0 {
					carry = append([]byte(nil), chunk[len(chunk)-tail:]...)
					chunk = chunk[:len(chunk)-tail]
				}
			}
			if err := writeJSONEscapedChunk(w, chunk); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			if len(carry) > 0 {
				if err := writeJSONEscapedChunk(w, carry); err != nil {
					return err
				}
			}
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return w.WriteByte('"')
}

func trailingIncompleteUTF8(b []byte) int {
	n := len(b)
	for i := 1; i <= 3 && i <= n; i++ {
		c := b[n-i]
		if c < 0x80 {
			return 0
		}
		if c >= 0xC0 {
			if !utf8.FullRune(b[n-i:]) {
				return i
			}
			return 0
		}
	}
	return 0
}

func writeJSONEscapedChunk(w *bufio.Writer, b []byte) error {
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			if _, err := w.WriteString(`\ufffd`); err != nil {
				return err
			}
			b = b[1:]
			continue
		}
		switch r {
		case '"':
			if _, err := w.WriteString(`\"`); err != nil {
				return err
			}
		case '\\':
			if _, err := w.WriteString(`\\`); err != nil {
				return err
			}
		case '\b':
			if _, err := w.WriteString(`\b`); err != nil {
				return err
			}
		case '\f':
			if _, err := w.WriteString(`\f`); err != nil {
				return err
			}
		case '\n':
			if _, err := w.WriteString(`\n`); err != nil {
				return err
			}
		case '\r':
			if _, err := w.WriteString(`\r`); err != nil {
				return err
			}
		case '\t':
			if _, err := w.WriteString(`\t`); err != nil {
				return err
			}
		default:
			if r < 0x20 {
				if _, err := fmt.Fprintf(w, `\u%04x`, r); err != nil {
					return err
				}
			} else if _, err := w.Write(b[:size]); err != nil {
				return err
			}
		}
		b = b[size:]
	}
	return nil
}
