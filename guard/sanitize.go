package guard

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// DefaultMaxCommandLen is the default maximum byte length of a persisted audit command.
const DefaultMaxCommandLen = 4096

// RedactedPlaceholder replaces sensitive values in persisted audit commands.
const RedactedPlaceholder = "[REDACTED]"

const truncatedSuffix = "...[truncated]"

var (
	rePEMPrivateKey             = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reUnterminatedPEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$`)
	reAuthSchemeVal             = regexp.MustCompile(`(?i)\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWT                       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reKnownTokens               = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	reURLUserinfo               = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)
	reJSONSecretKV              = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|pass|secret|client_secret|token_secret|signing_secret|webhook_secret|private_key|api_key|apikey|access_key|access_key_id|secret_access_key|security_token|access_token|refresh_token|id_token|auth_token|token|jwt|bearer|authorization|cookie|set-cookie|set_cookie|session_id|csrf_token|xsrf_token|credential|credentials|signature|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature)"\s*:\s*)"(?:\\.|[^"\\])*"`)
	reQuotedSecretKV            = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|PRIVATE_KEY|API_KEY|APIKEY|ACCESS_KEY|ACCESS_KEY_ID|SECRET_ACCESS_KEY|SECURITY_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|ID_TOKEN|AUTH_TOKEN|TOKEN|JWT|SESSION_ID|CSRF_TOKEN|XSRF_TOKEN|CREDENTIAL|CREDENTIALS|SIGNATURE))=((?:"(?:\\.|[^"\\])*"|'(?:[^'])*'))`)
	reTextSecretKV              = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|PRIVATE_KEY|API_KEY|APIKEY|ACCESS_KEY|ACCESS_KEY_ID|SECRET_ACCESS_KEY|SECURITY_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|ID_TOKEN|AUTH_TOKEN|TOKEN|JWT|SESSION_ID|CSRF_TOKEN|XSRF_TOKEN|CREDENTIAL|CREDENTIALS|SIGNATURE|X-AMZ-SIGNATURE|X-AMZ-CREDENTIAL|X-AMZ-SECURITY-TOKEN|X-GOOG-SIGNATURE))=([^&\s"'<>]+)`)
	reCLISecretFlagEq           = regexp.MustCompile(`(?i)(--(?:password|passwd|pwd|token|api-key|apikey|secret|auth-token|access-token|client-secret|private-key|cookie)=)((?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+))`)
	reCLISecretFlagSpace        = regexp.MustCompile(`(?i)(--(?:password|passwd|pwd|token|api-key|apikey|secret|auth-token|access-token|client-secret|private-key)\s+)((?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+))`)
	reCurlUserFlag              = regexp.MustCompile(`((?:^|\s)(?:-u|--user)(?:\s+|=))(["']?[^:\s"']+:)(?:[^"\s']+)(["']?)`)
)

// SanitizeCommand prepares a shell command string for audit storage by
// stripping NUL bytes (PostgreSQL TEXT safety), optionally redacting sensitive
// credentials/tokens, and enforcing a UTF-8-safe byte length bound.
func SanitizeCommand(cmd string, maxLen int, redact bool) string {
	if cmd == "" {
		return ""
	}
	out := strings.ReplaceAll(cmd, "\x00", "")
	if redact {
		out = redactCommandSecrets(out)
	}
	if maxLen <= 0 {
		maxLen = DefaultMaxCommandLen
	}
	return truncateUTF8(out, maxLen)
}

func redactCommandSecrets(s string) string {
	out := rePEMPrivateKey.ReplaceAllString(s, RedactedPlaceholder)
	out = reUnterminatedPEMPrivateKey.ReplaceAllString(out, RedactedPlaceholder)
	out = reAuthSchemeVal.ReplaceAllString(out, "$1 "+RedactedPlaceholder)
	out = reJWT.ReplaceAllString(out, RedactedPlaceholder)
	out = reKnownTokens.ReplaceAllString(out, RedactedPlaceholder)
	out = reURLUserinfo.ReplaceAllString(out, "${1}"+RedactedPlaceholder+"${3}")
	out = reJSONSecretKV.ReplaceAllString(out, `$1"`+RedactedPlaceholder+`"`)
	out = reCLISecretFlagEq.ReplaceAllString(out, `${1}`+RedactedPlaceholder)
	out = reCLISecretFlagSpace.ReplaceAllString(out, `${1}`+RedactedPlaceholder)
	out = reCurlUserFlag.ReplaceAllString(out, `${1}${2}`+RedactedPlaceholder+`${3}`)
	out = reQuotedSecretKV.ReplaceAllString(out, `${1}=`+RedactedPlaceholder)
	out = reTextSecretKV.ReplaceAllString(out, `${1}=`+RedactedPlaceholder)
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncatedSuffix) {
		return cutUTF8(s, maxBytes)
	}
	prefix := cutUTF8(s, maxBytes-len(truncatedSuffix))
	return prefix + truncatedSuffix
}

func cutUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
