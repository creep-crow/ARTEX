package traffic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/textproto"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reEmbeddedURL        = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `)\]]+`)
	reEmbeddedHeaderLine = regexp.MustCompile(`(?im)(^|[\s` + "`" + `"'(\[])(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token|X-Access-Token|X-Session-Token|X-CSRF-Token|X-XSRF-Token)([ \t]*:[ \t]*)([^\r\n` + "`" + `"']+)`)
)

// ExportRedactor provides a unified, default-on redaction layer for all ARTEX
// report exports and cold task archives, wrapping traffic/redact.go primitives.
type ExportRedactor struct {
	Enabled bool
}

// DefaultExportRedactor returns a redactor with redaction enabled (fail-closed default).
func DefaultExportRedactor() ExportRedactor {
	return ExportRedactor{Enabled: true}
}

// NoopExportRedactor returns a pass-through redactor used only after an
// authorized, audited administrator explicitly opts out of redaction.
func NoopExportRedactor() ExportRedactor {
	return ExportRedactor{Enabled: false}
}

// RedactHeaderValue masks sensitive HTTP header values.
func (r ExportRedactor) RedactHeaderValue(name, value string) string {
	if !r.Enabled {
		return value
	}
	return RedactHeaderValue(name, value)
}

// RedactURL masks userinfo, credential query parameters, and sensitive fragments.
func (r ExportRedactor) RedactURL(rawURL string) string {
	if !r.Enabled {
		return rawURL
	}
	return RedactURL(rawURL)
}

// RedactText masks embedded HTTP auth/cookie/token header lines, inline URLs
// with credentials or token query parameters, and known secret patterns
// (PEM keys, Bearer/Basic, JWTs, known API tokens, JSON and key=value secrets).
func (r ExportRedactor) RedactText(s string) string {
	if !r.Enabled || s == "" {
		return s
	}
	out := reEmbeddedHeaderLine.ReplaceAllStringFunc(s, func(line string) string {
		m := reEmbeddedHeaderLine.FindStringSubmatch(line)
		if len(m) != 5 {
			return line
		}
		return m[1] + m[2] + m[3] + RedactHeaderValue(m[2], m[4])
	})
	out = reEmbeddedURL.ReplaceAllStringFunc(out, func(raw string) string {
		trimmed, suffix := trimURLTrailingPunct(raw)
		return RedactURL(trimmed) + suffix
	})
	return RedactTextPatterns(out)
}

func trimURLTrailingPunct(raw string) (string, string) {
	end := len(raw)
	for end > 0 {
		switch raw[end-1] {
		case '.', ',', ';':
			end--
		default:
			return raw[:end], raw[end:]
		}
	}
	return raw, ""
}

// RedactHTTPHead redacts an HTTP/1.x request or response header block.
// For requests, the request-line target is redacted via RedactURL.
// Every header line is passed through RedactHeaderValue.
func (r ExportRedactor) RedactHTTPHead(head string, isRequest bool) string {
	if !r.Enabled || head == "" {
		return head
	}
	sep := "\n"
	if strings.Contains(head, "\r\n") {
		sep = "\r\n"
	}
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		if i == 0 {
			if isRequest {
				lines[i] = redactRequestLine(line)
			} else if !strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
				lines[i] = r.RedactText(line)
			}
			continue
		}
		if name, val, ok := strings.Cut(line, ":"); ok {
			trimmedName := strings.TrimSpace(name)
			if trimmedName != "" {
				trimmedVal := strings.TrimSpace(val)
				redactedVal := RedactHeaderValue(trimmedName, trimmedVal)
				if redactedVal == "" {
					lines[i] = name + ":"
				} else {
					lines[i] = name + ": " + redactedVal
				}
				continue
			}
		}
		lines[i] = r.RedactText(line)
	}
	return strings.Join(lines, sep)
}

func redactRequestLine(line string) string {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return RedactTextPatterns(line)
	}
	parts[1] = RedactURL(parts[1])
	return strings.Join(parts, " ")
}

// ExtractHTTPContentType extracts the Content-Type header value from a raw
// HTTP/1.x header block, returning "" when absent.
func ExtractHTTPContentType(head string) string {
	if head == "" {
		return ""
	}
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	for i, line := range strings.Split(normalized, "\n") {
		if i == 0 || line == "" {
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)), "Content-Type") {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// RedactBody redacts a body according to its MIME type. When redaction is
// enabled and the body is binary or malformed structured content, it returns
// (nil, omitReason) so callers fail closed instead of leaking raw bytes.
func (r ExportRedactor) RedactBody(mimeType string, body []byte) ([]byte, string) {
	if !r.Enabled {
		return body, ""
	}
	return redactBodyReliable(mimeType, body)
}

// RedactStream reads and redacts a body stream up to MaxRedactBodyBytes.
// When redaction is disabled, it returns the reader unchanged.
func (r ExportRedactor) RedactStream(src io.Reader, mimeType string) (RedactedStreamResult, error) {
	if !r.Enabled {
		return RedactedStreamResult{Reader: src}, nil
	}
	res, err := RedactStream(src, mimeType)
	if err != nil || res.Omitted || res.Size == 0 || res.Reader == nil {
		return res, err
	}
	raw, err := io.ReadAll(res.Reader)
	if err != nil {
		return RedactedStreamResult{}, err
	}
	var enhanced []byte
	if redactedJSON, jerr := r.RedactJSON(raw); jerr == nil {
		enhanced = redactedJSON
	} else {
		enhanced = []byte(r.RedactText(string(raw)))
	}
	return RedactedStreamResult{
		Reader: bytes.NewReader(enhanced),
		Size:   int64(len(enhanced)),
	}, nil
}

// RedactJSON parses a JSON document and recursively masks sensitive keys,
// embedded URLs, HTTP header lines, and secret patterns. Returns an error if
// the input is not valid JSON (fail closed).
func (r ExportRedactor) RedactJSON(raw []byte) ([]byte, error) {
	if !r.Enabled || len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("parse JSON for redaction: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("trailing data in JSON for redaction")
	}
	redacted, changed := r.redactExportJSONValue(parsed)
	if !changed {
		return raw, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (r ExportRedactor) redactExportJSONValue(v any) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range x {
			if isSensitiveKey(k) {
				if isNumericTokenCounterKey(k) {
					if _, isNum := val.(json.Number); isNum {
						continue
					}
				}
				if val != nil {
					if s, ok := val.(string); !ok || s != "" {
						x[k] = RedactedPlaceholder
						changed = true
					}
				}
				continue
			}
			nv, c := r.redactExportJSONValue(val)
			if c {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	case []any:
		changed := false
		for i, elem := range x {
			nv, c := r.redactExportJSONValue(elem)
			if c {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case string:
		nv := r.RedactText(x)
		return nv, nv != x
	default:
		return v, false
	}
}

// RedactJSONLStream redacts a newline-delimited JSON (JSONL / NDJSON) stream
// line by line. Each JSON object line is recursively redacted; non-JSON text
// lines are redacted via RedactText. If a single line exceeds MaxRedactBodyBytes,
// it is replaced with a fail-closed omission JSON object rather than writing raw bytes.
func (r ExportRedactor) RedactJSONLStream(src io.Reader, dst io.Writer) error {
	if !r.Enabled {
		_, err := io.Copy(dst, src)
		return err
	}
	br := bufio.NewReaderSize(src, 64*1024)
	for {
		line, exceeded, eof, err := readBoundedLine(br, MaxRedactBodyBytes)
		if err != nil {
			return err
		}
		if len(line) == 0 && !exceeded && eof {
			return nil
		}
		if exceeded {
			omitted, _ := json.Marshal(map[string]any{
				"_redacted_omitted": true,
				"reason":            fmt.Sprintf("line exceeds %d-byte safe redaction limit and was omitted to prevent partial secret leakage", MaxRedactBodyBytes),
			})
			if _, err := dst.Write(append(omitted, '\n')); err != nil {
				return err
			}
			if eof {
				return nil
			}
			continue
		}
		hasNewline := len(line) > 0 && line[len(line)-1] == '\n'
		trimmedLine := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		var out []byte
		if len(bytes.TrimSpace(trimmedLine)) == 0 {
			out = trimmedLine
		} else if bytes.IndexByte(trimmedLine, 0) >= 0 {
			omitted, _ := json.Marshal(map[string]any{
				"_redacted_omitted": true,
				"reason":            BinaryOmitReason,
			})
			out = omitted
		} else if redactedJSON, jerr := r.RedactJSON(trimmedLine); jerr == nil {
			out = redactedJSON
		} else {
			out = []byte(r.RedactText(string(trimmedLine)))
		}
		if hasNewline {
			out = append(out, '\n')
		}
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if eof {
			return nil
		}
	}
}

func readBoundedLine(br *bufio.Reader, limit int64) (line []byte, exceeded bool, eof bool, err error) {
	var buf bytes.Buffer
	for {
		frag, rerr := br.ReadSlice('\n')
		if rerr == nil {
			if !exceeded {
				if int64(buf.Len()+len(frag)) > limit {
					exceeded = true
					buf.Reset()
				} else {
					buf.Write(frag)
				}
			}
			return buf.Bytes(), exceeded, false, nil
		}
		if rerr == bufio.ErrBufferFull {
			if !exceeded {
				if int64(buf.Len()+len(frag)) > limit {
					exceeded = true
					buf.Reset()
				} else {
					buf.Write(frag)
				}
			}
			continue
		}
		if rerr == io.EOF {
			if len(frag) > 0 && !exceeded {
				if int64(buf.Len()+len(frag)) > limit {
					exceeded = true
					buf.Reset()
				} else {
					buf.Write(frag)
				}
			}
			return buf.Bytes(), exceeded, true, nil
		}
		return nil, false, false, rerr
	}
}

// RedactFindings returns deep-copied, redacted versions of findings and assets
// without mutating the input slices or maps.
func (r ExportRedactor) RedactFindings(fs []*db.DBFinding, assets map[int64]*db.Asset) ([]*db.DBFinding, map[int64]*db.Asset) {
	if !r.Enabled {
		return fs, assets
	}
	var outFindings []*db.DBFinding
	if fs != nil {
		outFindings = make([]*db.DBFinding, len(fs))
		for i, f := range fs {
			if f == nil {
				continue
			}
			cp := *f
			cp.Name = r.RedactText(f.Name)
			cp.Summary = r.RedactText(f.Summary)
			cp.Evidence = r.RedactText(f.Evidence)
			cp.Report = r.RedactText(f.Report)
			cp.TaskDescription = r.RedactText(f.TaskDescription)
			if len(f.TrafficBindings) > 0 {
				cp.TrafficBindings = make([]db.FindingTrafficBinding, len(f.TrafficBindings))
				for j, b := range f.TrafficBindings {
					cp.TrafficBindings[j] = r.RedactTrafficBinding(b)
				}
			}
			outFindings[i] = &cp
		}
	}
	var outAssets map[int64]*db.Asset
	if assets != nil {
		outAssets = make(map[int64]*db.Asset, len(assets))
		for id, a := range assets {
			if a == nil {
				continue
			}
			cp := *a
			cp.URL = r.RedactURL(a.URL)
			outAssets[id] = &cp
		}
	}
	return outFindings, outAssets
}

// RedactTrafficBinding returns a redacted copy of a FindingTrafficBinding.
func (r ExportRedactor) RedactTrafficBinding(b db.FindingTrafficBinding) db.FindingTrafficBinding {
	if !r.Enabled {
		return b
	}
	b.Note = r.RedactText(b.Note)
	b.Snapshot.URL = r.RedactURL(b.Snapshot.URL)
	b.Snapshot.ReqHead = r.RedactHTTPHead(b.Snapshot.ReqHead, true)
	b.Snapshot.RespHead = r.RedactHTTPHead(b.Snapshot.RespHead, false)
	return b
}

// redactMalformedURL handles URLs that fail url.Parse (for example, invalid
// ports or unescaped spaces) so userinfo, query, and fragment secrets are still
// masked fail-closed.
func redactMalformedURL(raw string) string {
	beforeFrag, frag, hasFrag := strings.Cut(raw, "#")
	base, query, hasQuery := strings.Cut(beforeFrag, "?")

	if schemeIdx := strings.Index(base, "://"); schemeIdx >= 0 {
		afterScheme := base[schemeIdx+3:]
		authority := afterScheme
		rest := ""
		if slashIdx := strings.IndexByte(afterScheme, '/'); slashIdx >= 0 {
			authority = afterScheme[:slashIdx]
			rest = afterScheme[slashIdx:]
		}
		if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
			base = base[:schemeIdx+3] + RedactedPlaceholder + "@" + authority[atIdx+1:] + rest
		}
	}

	var b strings.Builder
	b.WriteString(base)
	if hasQuery {
		b.WriteByte('?')
		redactedQuery, _ := redactQueryString(query)
		b.WriteString(redactedQuery)
	}
	if hasFrag {
		b.WriteByte('#')
		if prefix, q, ok := strings.Cut(frag, "?"); ok {
			redactedFragQ, _ := redactQueryString(q)
			b.WriteString(prefix)
			b.WriteByte('?')
			b.WriteString(redactedFragQ)
		} else {
			redactedFrag, changed := redactQueryString(frag)
			if changed {
				b.WriteString(redactedFrag)
			} else if looksLikeSecretValue(frag) {
				b.WriteString(RedactedPlaceholder)
			} else {
				b.WriteString(frag)
			}
		}
	}
	return RedactTextPatterns(b.String())
}
