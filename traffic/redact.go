package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"strings"
)

// RedactedPlaceholder replaces sensitive values in shareable traffic exports.
const RedactedPlaceholder = "[REDACTED]"

// MaxRedactBodyBytes bounds how much of a single text body is buffered for
// complete, reliable redaction. Bodies larger than this limit are omitted from
// default shareable exports rather than using fixed-overlap chunked redaction.
const MaxRedactBodyBytes int64 = 4 * 1024 * 1024

var (
	rePEMPrivateKey             = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reUnterminatedPEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	reAuthSchemeVal             = regexp.MustCompile(`(?i)\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT                       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reKnownTokens               = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	reJSONSecretKV              = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|pass|secret|client_secret|token_secret|signing_secret|webhook_secret|private_key|api_key|apikey|access_key|access_key_id|secret_access_key|security_token|access_token|refresh_token|id_token|auth_token|token|jwt|bearer|authorization|cookie|set-cookie|set_cookie|session|session_id|sid|csrf|csrf_token|xsrf_token|credential|credentials|signature|sig|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|credit_card|card_number|cvv|ssn)"\s*:\s*)"(?:\\.|[^"\\])*"`)
	reTextSecretKV              = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|client_secret|private_key|api_key|apikey|access_key|access_key_id|secret_access_key|security_token|access_token|refresh_token|id_token|auth_token|token|jwt|session_id|sid|csrf_token|xsrf_token|signature|sig|sign|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential|ossaccesskeyid|x-oss-signature|x-oss-security-token|q-signature)=([^&\s"'<>]+)`)
)

// exactSensitiveKeys matches normalized (lowercased, punctuation-stripped) keys
// whose values must always be redacted.
var exactSensitiveKeys = map[string]struct{}{
	"pass": {}, "passwd": {}, "password": {}, "pwd": {},
	"secret": {}, "token": {}, "jwt": {}, "bearer": {},
	"auth": {}, "authorization": {}, "proxyauthorization": {},
	"cookie": {}, "setcookie": {}, "session": {}, "sessionid": {}, "sid": {},
	"csrf": {}, "csrftoken": {}, "xsrf": {}, "xsrftoken": {},
	"key": {}, "apikey": {}, "accesskey": {}, "accesskeyid": {}, "secretaccesskey": {},
	"privatekey": {}, "securitytoken": {}, "credential": {}, "credentials": {},
	"sig": {}, "sign": {}, "signature": {}, "hmac": {},
	"pin": {}, "cvv": {}, "ssn": {}, "creditcard": {}, "cardnumber": {},
}

// sensitiveKeySubstrings matches longer unambiguous substrings in normalized
// header/query/body key names.
var sensitiveKeySubstrings = []string{
	"password", "passwd", "secret", "token", "apikey", "accesskey",
	"privatekey", "credential", "authorization", "cookie", "sessionid",
	"signature", "creditcard", "cardnumber", "xamzcredential", "xgoogcredential",
	"ossaccesskeyid", "qkeytime", "qak",
}

func normalizeKey(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isSensitiveKey(name string) bool {
	norm := normalizeKey(name)
	if norm == "" {
		return false
	}
	if _, ok := exactSensitiveKeys[norm]; ok {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

func isSensitiveHeaderName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	}
	return isSensitiveKey(lower)
}

func looksLikeSecretValue(val string) bool {
	if reJWT.MatchString(val) || reKnownTokens.MatchString(val) || reAuthSchemeVal.MatchString(val) {
		return true
	}
	return false
}

// RedactHeaderValue returns a redacted copy of an HTTP header value for
// shareable outputs. Authorization preserves the auth scheme prefix; Cookie and
// Set-Cookie preserve cookie names (and Set-Cookie attributes) while redacting
// every cookie value; Location/Referer redact signed URLs.
func RedactHeaderValue(name, value string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization":
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return ""
		}
		if scheme, rest, ok := strings.Cut(trimmed, " "); ok && strings.TrimSpace(rest) != "" {
			return scheme + " " + RedactedPlaceholder
		}
		return RedactedPlaceholder
	case "cookie":
		return redactCookieHeader(value)
	case "set-cookie":
		return redactSetCookieHeader(value)
	case "location", "referer", "referrer":
		return RedactURL(value)
	}
	if isSensitiveHeaderName(lower) {
		if strings.TrimSpace(value) == "" {
			return ""
		}
		return RedactedPlaceholder
	}
	return RedactTextPatterns(value)
}

func redactCookieHeader(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	parts := strings.Split(value, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		k, _, hasEq := strings.Cut(trimmed, "=")
		k = strings.TrimSpace(k)
		if hasEq && k != "" {
			out = append(out, k+"="+RedactedPlaceholder)
		} else {
			out = append(out, RedactedPlaceholder)
		}
	}
	return strings.Join(out, "; ")
}

func redactSetCookieHeader(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	parts := strings.Split(value, ";")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if i == 0 {
			k, _, hasEq := strings.Cut(trimmed, "=")
			k = strings.TrimSpace(k)
			if hasEq && k != "" {
				out = append(out, k+"="+RedactedPlaceholder)
			} else {
				out = append(out, RedactedPlaceholder)
			}
			continue
		}
		// Preserve standard Set-Cookie attributes (Path, Domain, Expires,
		// Max-Age, SameSite, Secure, HttpOnly, Partitioned, Priority).
		out = append(out, trimmed)
	}
	return strings.Join(out, "; ")
}

// RedactURL redacts userinfo, signed/credential query parameters, and sensitive
// fragment parameters from absolute or relative URLs while preserving the
// non-sensitive path and query structure.
func RedactURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return rawURL
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return redactMalformedURL(rawURL)
	}
	changed := false
	if u.User != nil {
		u.User = url.User(RedactedPlaceholder)
		changed = true
	}
	if u.RawQuery != "" {
		redactedQuery, qChanged := redactQueryString(u.RawQuery)
		if qChanged {
			u.RawQuery = redactedQuery
			changed = true
		}
	}
	if u.Fragment != "" {
		var redactedFrag string
		var fChanged bool
		if prefix, q, ok := strings.Cut(u.Fragment, "?"); ok {
			rq, qChanged := redactQueryString(q)
			if qChanged {
				redactedFrag = prefix + "?" + rq
				fChanged = true
			}
		} else {
			redactedFrag, fChanged = redactQueryString(u.Fragment)
		}
		if fChanged {
			u.Fragment = redactedFrag
			u.RawFragment = ""
			changed = true
		} else if looksLikeSecretValue(u.Fragment) {
			u.Fragment = RedactedPlaceholder
			u.RawFragment = ""
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	return u.String()
}

func redactQueryString(rawQuery string) (string, bool) {
	parts := strings.Split(rawQuery, "&")
	changed := false
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		dk, err := url.QueryUnescape(k)
		if err != nil {
			dk = k
		}
		dv := v
		if hasEq {
			if un, err := url.QueryUnescape(v); err == nil {
				dv = un
			}
		}
		if isSensitiveKey(dk) || (hasEq && looksLikeSecretValue(dv)) {
			if hasEq {
				parts[i] = k + "=" + RedactedPlaceholder
			} else {
				parts[i] = RedactedPlaceholder
			}
			changed = true
		}
	}
	if !changed {
		return rawQuery, false
	}
	return strings.Join(parts, "&"), true
}

// RedactTextPatterns redacts known credential formats (PEM private keys,
// Bearer/Basic credentials, JWTs, well-known API tokens, and sensitive
// key=value / JSON-like pairs) in arbitrary text.
func RedactTextPatterns(s string) string {
	if s == "" {
		return s
	}
	out := rePEMPrivateKey.ReplaceAllString(s, RedactedPlaceholder)
	out = reUnterminatedPEMPrivateKey.ReplaceAllString(out, RedactedPlaceholder)
	out = reAuthSchemeVal.ReplaceAllString(out, "$1 "+RedactedPlaceholder)
	out = reJWT.ReplaceAllString(out, RedactedPlaceholder)
	out = reKnownTokens.ReplaceAllString(out, RedactedPlaceholder)
	out = reJSONSecretKV.ReplaceAllString(out, `$1"`+RedactedPlaceholder+`"`)
	out = reTextSecretKV.ReplaceAllString(out, `$1=`+RedactedPlaceholder)
	return out
}

// RedactBody redacts sensitive fields and credential patterns in a text HTTP
// request or response body according to its MIME type (JSON, form-urlencoded,
// multipart/form-data, or plain text). If a structured body cannot be reliably
// parsed, it returns nil so callers omit the body rather than risking leakage.
func RedactBody(mimeType string, body []byte) []byte {
	redacted, omitReason := redactBodyReliable(mimeType, body)
	if omitReason != "" {
		return nil
	}
	return redacted
}

// BinaryOmitReason explains why binary bodies are omitted from default
// shareable HAR exports.
const BinaryOmitReason = "binary content cannot be reliably redacted"

// extraBinaryTypes covers additional binary document and serialization formats
// beyond traffic's preview binaryTypes list.
var extraBinaryTypes = []string{
	"application/msword",
	"application/vnd.ms-",
	"application/vnd.openxmlformats-officedocument.",
	"application/protobuf",
	"application/x-protobuf",
	"application/grpc",
	"application/msgpack",
	"application/cbor",
	"application/bson",
}

func isBinaryForRedaction(mimeType string, body []byte) bool {
	if isBinaryBody(mimeType, body) {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(mimeType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range extraBinaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return bytes.IndexByte(body, 0) >= 0
}

func redactBodyReliable(mimeType string, body []byte) ([]byte, string) {
	if len(body) == 0 {
		return body, ""
	}
	if isBinaryForRedaction(mimeType, body) {
		return nil, BinaryOmitReason
	}
	rawMime := strings.ToLower(strings.TrimSpace(mimeType))
	mediaType, params, parseErr := mime.ParseMediaType(mimeType)
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	isExplicitJSON := strings.Contains(mediaType, "json") || (parseErr != nil && strings.Contains(rawMime, "json"))
	if isExplicitJSON {
		if redacted, ok := redactJSONBody(body); ok {
			return redacted, ""
		}
		return nil, "malformed or truncated JSON body could not be reliably parsed for redaction"
	}

	isExplicitMultipart := strings.HasPrefix(mediaType, "multipart/") || (parseErr != nil && strings.Contains(rawMime, "multipart/"))
	if isExplicitMultipart {
		if params["boundary"] == "" {
			return nil, "multipart body missing boundary parameter and could not be reliably parsed for redaction"
		}
		redacted, omitReason := redactMultipartBody(body, params["boundary"])
		if omitReason == "" {
			return redacted, ""
		}
		return nil, omitReason
	}

	if mediaType == "application/x-www-form-urlencoded" {
		redacted, _ := redactQueryString(string(body))
		return []byte(RedactTextPatterns(redacted)), ""
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		if redacted, ok := redactJSONBody(body); ok {
			return redacted, ""
		}
	}
	return []byte(RedactTextPatterns(string(body))), ""
}

func redactJSONBody(body []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, false
	}
	// Ensure there is no trailing non-JSON data or extra JSON documents.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	redacted, changed := redactJSONValue(parsed)
	if !changed {
		return body, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

func isNumericTokenCounterKey(name string) bool {
	norm := normalizeKey(name)
	return strings.HasSuffix(norm, "tokens") ||
		strings.HasSuffix(norm, "tokencount") ||
		strings.HasSuffix(norm, "tokensused")
}

func redactJSONValue(v any) (any, bool) {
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
			nv, c := redactJSONValue(val)
			if c {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	case []any:
		changed := false
		for i, elem := range x {
			nv, c := redactJSONValue(elem)
			if c {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case string:
		nv := redactStringValue(x)
		return nv, nv != x
	default:
		return v, false
	}
}

func redactStringValue(s string) string {
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if ru := RedactURL(s); ru != s {
			return ru
		}
	}
	return RedactTextPatterns(s)
}

func redactMultipartBody(body []byte, boundary string) ([]byte, string) {
	const malformedReason = "malformed or truncated multipart body could not be reliably parsed for redaction"
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out bytes.Buffer
	mw := multipart.NewWriter(&out)
	if err := mw.SetBoundary(boundary); err != nil {
		return nil, malformedReason
	}
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, malformedReason
		}
		data, rerr := io.ReadAll(p)
		_ = p.Close()
		if rerr != nil {
			return nil, malformedReason
		}
		pw, cerr := mw.CreatePart(p.Header)
		if cerr != nil {
			return nil, malformedReason
		}
		if isSensitiveKey(p.FormName()) {
			_, _ = pw.Write([]byte(RedactedPlaceholder))
		} else {
			redactedPart, omitReason := redactBodyReliable(p.Header.Get("Content-Type"), data)
			if omitReason != "" {
				return nil, "multipart part omitted: " + omitReason
			}
			_, _ = pw.Write(redactedPart)
		}
	}
	if err := mw.Close(); err != nil {
		return nil, malformedReason
	}
	return out.Bytes(), ""
}

// RedactedStreamResult describes the outcome of redacting a text body stream.
// When Omitted is true, no body bytes should be written into shareable outputs
// and OmitReason explains why the body was omitted.
type RedactedStreamResult struct {
	Reader     io.Reader
	Size       int64
	Omitted    bool
	OmitReason string
}

// RedactStream reads up to MaxRedactBodyBytes so the entire body is inspected
// in one pass without relying on fixed-overlap chunked redaction. If the body
// exceeds MaxRedactBodyBytes or cannot be reliably parsed (for example,
// malformed or truncated JSON/multipart), the body is marked Omitted with an
// explicit reason instead of emitting partially redacted content.
func RedactStream(r io.Reader, mimeType string) (RedactedStreamResult, error) {
	return redactStreamWithLimit(r, mimeType, MaxRedactBodyBytes)
}

func redactStreamWithLimit(r io.Reader, mimeType string, limit int64) (RedactedStreamResult, error) {
	limited := io.LimitReader(r, limit+1)
	buf, err := io.ReadAll(limited)
	if err != nil {
		return RedactedStreamResult{}, err
	}
	if int64(len(buf)) > limit {
		return RedactedStreamResult{
			Omitted:    true,
			OmitReason: fmt.Sprintf("body exceeds %d-byte safe redaction limit and was omitted to prevent partial secret leakage", limit),
		}, nil
	}
	if len(buf) == 0 {
		return RedactedStreamResult{
			Reader: bytes.NewReader(nil),
			Size:   0,
		}, nil
	}
	redacted, omitReason := redactBodyReliable(mimeType, buf)
	if omitReason != "" {
		return RedactedStreamResult{
			Omitted:    true,
			OmitReason: omitReason,
		}, nil
	}
	return RedactedStreamResult{
		Reader: bytes.NewReader(redacted),
		Size:   int64(len(redacted)),
	}, nil
}
