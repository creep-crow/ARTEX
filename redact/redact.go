// Package redact provides deterministic secret, credential, authorization header,
// and configurable PII regex scrubbing for LLM audit records and archive exports.
package redact

import (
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

var builtinRules = []rule{
	// PEM private keys (both literal newlines and JSON-escaped \n sequences).
	{
		re:   regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		repl: Placeholder,
	},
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
	// Common provider API keys and tokens.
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
	// JSON Web Tokens (header.payload.signature).
	{
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		repl: Placeholder,
	},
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

// Redact applies all built-in and custom redaction rules to s in a deterministic
// order. A nil Redactor falls back to Default().
func (r *Redactor) Redact(s string) string {
	if s == "" {
		return ""
	}
	if r == nil {
		r = Default()
	}
	out := s
	for _, rl := range builtinRules {
		out = rl.re.ReplaceAllString(out, rl.repl)
	}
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
