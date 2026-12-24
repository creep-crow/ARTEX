// Package redact provides deterministic secret, credential, authorization header,
// and configurable PII regex scrubbing for LLM audit records and archive exports.
package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Placeholder replaces redacted secret and PII values. It contains no quotes or
// escape characters so substituting it inside JSON strings preserves JSON validity.
const Placeholder = "[REDACTED]"

type rule struct {
	re   *regexp.Regexp
	repl string
}

// CoreOptions configures optional passes applied alongside the shared core
// credential rules in RedactCore.
type CoreOptions struct {
	// UnterminatedPEM scrubs truncated PEM private key blocks from the BEGIN
	// marker through the end of the string. Leave false when redacting raw JSON
	// strings so closing quotes and braces remain intact.
	UnterminatedPEM bool
	// AuthSchemes scrubs standalone Bearer, Basic, and Digest credentials.
	AuthSchemes bool
}

var (
	// Shared core credential regexes compiled once and reused across packages.
	rePEMPrivateKey             = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reUnterminatedPEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	reAuthSchemeVal             = regexp.MustCompile(`(?i)\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT                       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)

	// Common provider API keys and tokens.
	providerTokenRules = []rule{
		{
			re:   regexp.MustCompile(`\bsk-(?:ant|proj)-[A-Za-z0-9_-]{10,}\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
			repl: Placeholder,
		},
		{
			re:   regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
			repl: Placeholder,
		},
	}
)

var builtinStructuredRules = []rule{
	// Authorization / Proxy-Authorization headers (HTTP header or JSON key-value).
	{
		re:   regexp.MustCompile(`(?i)("?(?:proxy-)?authorization"?\s*[:=]\s*"?(?:Bearer|Basic|Token|Digest|ApiKey)\s+)([^\s"',;\r\n\\]+)`),
		repl: `${1}` + Placeholder,
	},
	// Standalone Bearer / Basic credentials anywhere in text.
	{
		re:   regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`),
		repl: `${1}` + Placeholder,
	},
	{
		re:   regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{12,})`),
		repl: `${1}` + Placeholder,
	},
	// Sensitive HTTP headers (x-api-key, api-key, x-auth-token, cookie, set-cookie).
	{
		re:   regexp.MustCompile(`(?i)("?(?:x-api-key|api-key|x-auth-token|x-access-token|x-secret-key|cookie|set-cookie)"?\s*:\s*")([^"\\\r\n]+)(")`),
		repl: `${1}` + Placeholder + `${3}`,
	},
	{
		re:   regexp.MustCompile(`(?im)^((?:x-api-key|api-key|x-auth-token|x-access-token|x-secret-key|cookie|set-cookie)\s*:\s*)([^\r\n]+)$`),
		repl: `${1}` + Placeholder,
	},
	// Sensitive JSON / key-value secret fields (string values only; avoids numeric token counters).
	{
		re:   regexp.MustCompile(`(?i)("(?:api_?key|access_token|refresh_token|id_token|auth_token|session_token|bearer_token|client_secret|secret_key|private_key|password|passwd)"\s*:\s*")([^"\\\r\n]+)(")`),
		repl: `${1}` + Placeholder + `${3}`,
	},
	{
		re:   regexp.MustCompile(`(?i)\b((?:api_?key|access_token|refresh_token|id_token|auth_token|session_token|bearer_token|client_secret|secret_key|private_key|password|passwd)\s*=\s*)([^\s&"',;\r\n]+)`),
		repl: `${1}` + Placeholder,
	},
	// Embedded credentials in URLs (scheme://user:pass@host).
	{
		re:   regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://)([^/\s:@"'` + "`" + `]+):([^/\s@"'` + "`" + `]+)(@)`),
		repl: `${1}${2}:` + Placeholder + `${4}`,
	},
}

func redactTokensAndJWT(s string) string {
	out := reJWT.ReplaceAllString(s, Placeholder)
	for _, rl := range providerTokenRules {
		out = rl.re.ReplaceAllString(out, rl.repl)
	}
	return out
}

// RedactCore applies the shared core credential rules (complete PEM private
// keys, JWTs, and supported provider tokens) along with any optional passes
// enabled in opts, preserving the canonical replacement order.
func RedactCore(s string, opts CoreOptions) string {
	if s == "" {
		return ""
	}
	out := rePEMPrivateKey.ReplaceAllString(s, Placeholder)
	if opts.UnterminatedPEM {
		out = reUnterminatedPEMPrivateKey.ReplaceAllString(out, Placeholder)
	}
	if opts.AuthSchemes {
		out = reAuthSchemeVal.ReplaceAllString(out, "$1 "+Placeholder)
	}
	return redactTokensAndJWT(out)
}

// RedactCorePatterns applies the shared core credential rules (complete PEM
// private keys, JWTs, and supported provider tokens) without unterminated PEM
// or standalone auth-scheme passes.
func RedactCorePatterns(s string) string {
	return RedactCore(s, CoreOptions{})
}

// RedactUnterminatedPEM scrubs truncated PEM private key blocks from the BEGIN
// marker through the end of s.
func RedactUnterminatedPEM(s string) string {
	if s == "" {
		return ""
	}
	return reUnterminatedPEMPrivateKey.ReplaceAllString(s, Placeholder)
}

// RedactAuthSchemes scrubs standalone Bearer, Basic, and Digest credentials in s.
func RedactAuthSchemes(s string) string {
	if s == "" {
		return ""
	}
	return reAuthSchemeVal.ReplaceAllString(s, "$1 "+Placeholder)
}

// LooksLikeSecretValue reports whether val contains a JWT, a supported provider
// token, or a standalone Bearer/Basic/Digest credential value.
func LooksLikeSecretValue(val string) bool {
	if val == "" {
		return false
	}
	if reJWT.MatchString(val) || reAuthSchemeVal.MatchString(val) {
		return true
	}
	for _, rl := range providerTokenRules {
		if rl.re.MatchString(val) {
			return true
		}
	}
	return false
}

// Redactor deterministically scrubs built-in secret formats and optional custom
// regex patterns from audit strings. It is safe for concurrent use.
type Redactor struct {
	custom []*regexp.Regexp
}

var (
	defaultOnce sync.Once
	defaultRed  *Redactor
)

// Default returns a shared Redactor configured with the built-in secret rules.
func Default() *Redactor {
	defaultOnce.Do(func() {
		defaultRed = &Redactor{}
	})
	return defaultRed
}

// ParsePatterns splits a newline-delimited list of regex patterns, trimming
// surrounding whitespace and discarding blank lines.
func ParsePatterns(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(raw, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// New compiles the supplied custom regex patterns on top of the built-in secret
// rules. Any invalid pattern returns an error describing which pattern failed.
func New(patterns []string) (*Redactor, error) {
	if len(patterns) == 0 {
		return Default(), nil
	}
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("invalid redact pattern %q: %w", p, err)
		}
		compiled = append(compiled, re)
	}
	if len(compiled) == 0 {
		return Default(), nil
	}
	return &Redactor{custom: compiled}, nil
}

var (
	reSensitiveJSONArray = regexp.MustCompile(`(?i)("(x-api-key|api-key|x-auth-token|x-access-token|x-secret-key|cookie|set-cookie|(?:proxy-)?authorization|api_?key|access_token|refresh_token|id_token|auth_token|session_token|bearer_token|client_secret|secret_key|private_key|password|passwd|token|secret|credential)"\s*:\s*\[)(\s*(?:(?:"(?:[^"\\]|\\.)*"|[^,\[\]"\s]+)(?:\s*,\s*(?:"(?:[^"\\]|\\.)*"|[^,\[\]"\s]+))*)?\s*)(\])`)
	reJSONStringLiteral  = regexp.MustCompile(`"(?:[^"\\]|\\.)+"`)
	reAuthSchemePrefix   = regexp.MustCompile(`(?i)^"((?:Bearer|Basic|Token|Digest|ApiKey)\s+)(.+)"$`)
)

func redactSensitiveJSONArrays(s string) string {
	return reSensitiveJSONArray.ReplaceAllStringFunc(s, func(match string) string {
		parts := reSensitiveJSONArray.FindStringSubmatch(match)
		if len(parts) != 5 {
			return match
		}
		prefix, key, body, suffix := parts[1], strings.ToLower(parts[2]), parts[3], parts[4]
		isAuth := key == "authorization" || key == "proxy-authorization"
		redactedBody := reJSONStringLiteral.ReplaceAllStringFunc(body, func(lit string) string {
			if isAuth {
				if m := reAuthSchemePrefix.FindStringSubmatch(lit); len(m) == 3 {
					return `"` + m[1] + Placeholder + `"`
				}
			}
			return `"` + Placeholder + `"`
		})
		return prefix + redactedBody + suffix
	})
}

// Redact applies all built-in and custom redaction rules to s in a deterministic
// order. A nil Redactor falls back to Default().
func (r *Redactor) Redact(s string) string {
	if s == "" {
		return ""
	}
	if r == nil {
		r = Default()
	}
	out := rePEMPrivateKey.ReplaceAllString(s, Placeholder)
	out = redactSensitiveJSONArrays(out)
	for _, rl := range builtinStructuredRules {
		out = rl.re.ReplaceAllString(out, rl.repl)
	}
	out = redactTokensAndJWT(out)
	for _, re := range r.custom {
		out = re.ReplaceAllString(out, Placeholder)
	}
	return out
}

// RedactJSONFields parses a JSON object row, applies Redact to each named field
// whose value is a non-empty string, and re-marshals the JSON object. Non-object
// inputs are returned untouched.
func (r *Redactor) RedactJSONFields(raw []byte, fields ...string) ([]byte, error) {
	if len(raw) == 0 || len(fields) == 0 {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return raw, nil
	}
	changed := false
	for _, field := range fields {
		v, ok := obj[field]
		if !ok || v == nil {
			continue
		}
		str, ok := v.(string)
		if !ok || str == "" {
			continue
		}
		redacted := r.Redact(str)
		if redacted != str {
			obj[field] = redacted
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(obj)
}

var sensitiveJSONKeys = map[string]bool{
	"api_key":             true,
	"apikey":              true,
	"api-key":             true,
	"x-api-key":           true,
	"access_token":        true,
	"refresh_token":       true,
	"id_token":            true,
	"auth_token":          true,
	"session_token":       true,
	"bearer_token":        true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-secret-key":        true,
	"client_secret":       true,
	"secret_key":          true,
	"private_key":         true,
	"password":            true,
	"passwd":              true,
	"cookie":              true,
	"set-cookie":          true,
	"authorization":       true,
	"proxy-authorization": true,
	"token":               true,
	"secret":              true,
	"credential":          true,
}

func isSensitiveJSONKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	if strings.HasSuffix(k, "_hint") || strings.HasPrefix(k, "has_") ||
		strings.HasSuffix(k, "_tokens") || strings.HasSuffix(k, "_count") ||
		strings.HasPrefix(k, "max_tokens") || k == "session_header_key" {
		return false
	}
	return sensitiveJSONKeys[k]
}

// RedactJSON parses any valid JSON payload, recursively redacts string leaf
// values (and non-empty string values under sensitive credential keys) while
// preserving numeric precision via json.Number, and re-marshals only if any
// value changed.
func (r *Redactor) RedactJSON(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil
	}
	if r == nil {
		r = Default()
	}
	var val any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	redacted, changed := r.redactJSONValue(val)
	if !changed {
		return raw, nil
	}
	return json.Marshal(redacted)
}

func (r *Redactor) redactSensitiveString(key, s string) (string, bool) {
	if s == "" {
		return s, false
	}
	var next string
	if key == "authorization" || key == "proxy-authorization" {
		if red := r.Redact(s); red != s {
			next = red
		} else if s == Placeholder || strings.HasSuffix(s, " "+Placeholder) {
			next = s
		} else {
			next = Placeholder
		}
	} else {
		next = Placeholder
	}
	return next, next != s
}

func (r *Redactor) redactSensitiveJSONValue(key string, v any) (any, bool) {
	switch typed := v.(type) {
	case string:
		return r.redactSensitiveString(key, typed)
	case []any:
		changed := false
		for i, item := range typed {
			next, c := r.redactSensitiveJSONValue(key, item)
			if c {
				typed[i] = next
				changed = true
			}
		}
		return typed, changed
	case map[string]any:
		return r.redactJSONValue(typed)
	default:
		// Preserve numbers (including numeric token counters), booleans, and null.
		return v, false
	}
}

func (r *Redactor) redactJSONValue(v any) (any, bool) {
	switch typed := v.(type) {
	case string:
		out := r.Redact(typed)
		return out, out != typed
	case []any:
		changed := false
		for i, item := range typed {
			next, c := r.redactJSONValue(item)
			if c {
				typed[i] = next
				changed = true
			}
		}
		return typed, changed
	case map[string]any:
		changed := false
		for k, item := range typed {
			if isSensitiveJSONKey(k) {
				lk := strings.ToLower(strings.TrimSpace(k))
				next, c := r.redactSensitiveJSONValue(lk, item)
				if c {
					typed[k] = next
					changed = true
				}
				continue
			}
			next, c := r.redactJSONValue(item)
			if c {
				typed[k] = next
				changed = true
			}
		}
		return typed, changed
	default:
		return v, false
	}
}
