package traffic

import (
	"bytes"
	"fmt"
	"mime"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	ScopeExactHost    = "exact_host"
	ScopeWildcardHost = "wildcard_host"
	ScopeURLRegex     = "url_regex"

	SectionRequestHeader  = "request_header"
	SectionRequestQuery   = "request_query"
	SectionRequestBody    = "request_body"
	SectionResponseHeader = "response_header"
	SectionResponseBody   = "response_body"

	ActionAdd     = "add"
	ActionSet     = "set"
	ActionReplace = "replace"
	ActionRemove  = "remove"

	MatchModeString = "string"
	MatchModeRegex  = "regex"

	// maxRewriteBodySize caps request/response bodies eligible for match-and-replace
	// to avoid memory spikes when proxying large downloads or uploads.
	maxRewriteBodySize = 2 * 1024 * 1024 // 2 MiB
)

// RewriteRule defines one host- or URL-scoped proxy match-and-replace rule.
type RewriteRule struct {
	ID           int64    `json:"id"`
	TaskID       *int64   `json:"task_id,omitempty"`
	Name         string   `json:"name"`
	Priority     int      `json:"priority"`
	Enabled      bool     `json:"enabled"`
	ScopeType    string   `json:"scope_type"`
	ScopePattern string   `json:"scope_pattern"`
	Methods      []string `json:"methods"`
	Section      string   `json:"section"`
	Action       string   `json:"action"`
	MatchKey     string   `json:"match_key"`
	MatchMode    string   `json:"match_mode"`
	MatchPattern string   `json:"match_pattern"`
	ReplaceValue string   `json:"replace_value"`
}

type compiledRewriteRule struct {
	rule           RewriteRule
	isTaskRule     bool
	exactHasPort   bool
	wildcardSuffix string
	scopeRe        *regexp.Regexp
	methods        map[string]struct{}
	matchRe        *regexp.Regexp
}

type compiledRuleSet struct {
	reqHeader  []*compiledRewriteRule
	reqQuery   []*compiledRewriteRule
	reqBody    []*compiledRewriteRule
	respHeader []*compiledRewriteRule
	respBody   []*compiledRewriteRule
}

// ValidateRewriteRule normalizes and validates a RewriteRule before persistence
// or compilation so invalid regexes or missing scopes never enter the live proxy.
func ValidateRewriteRule(r *RewriteRule) error {
	if r == nil {
		return fmt.Errorf("规则不能为空")
	}
	r.Name = strings.TrimSpace(r.Name)
	r.ScopeType = strings.TrimSpace(r.ScopeType)
	r.ScopePattern = strings.TrimSpace(r.ScopePattern)
	r.Section = strings.TrimSpace(r.Section)
	r.Action = strings.TrimSpace(r.Action)
	r.MatchKey = strings.TrimSpace(r.MatchKey)
	r.MatchMode = strings.TrimSpace(r.MatchMode)
	if r.MatchMode == "" {
		r.MatchMode = MatchModeString
	}

	if r.ScopePattern == "" {
		return fmt.Errorf("必须指定作用范围 (Host / URL 正则)")
	}
	switch r.ScopeType {
	case ScopeExactHost:
		if strings.ContainsAny(r.ScopePattern, " \t\r\n/*") || strings.Contains(r.ScopePattern, "://") {
			return fmt.Errorf("精确域名格式无效 %q：请填写纯主机名或 host:port（不含协议、路径或通配符）", r.ScopePattern)
		}
		r.ScopePattern = strings.ToLower(r.ScopePattern)
		if strings.Contains(r.ScopePattern, ":") {
			h, p, err := net.SplitHostPort(r.ScopePattern)
			if err != nil || h == "" || p == "" {
				return fmt.Errorf("精确域名 host:port 格式无效 %q", r.ScopePattern)
			}
		}
	case ScopeWildcardHost:
		lower := strings.ToLower(r.ScopePattern)
		if !strings.HasPrefix(lower, "*.") {
			return fmt.Errorf("通配子域必须以 *. 开头，例如 *.acme.com")
		}
		suffix := strings.TrimPrefix(lower, "*.")
		if suffix == "" || strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") ||
			strings.ContainsAny(suffix, " \t\r\n/*:") || strings.Contains(suffix, "://") {
			return fmt.Errorf("通配子域格式无效 %q，例如 *.acme.com", r.ScopePattern)
		}
		r.ScopePattern = lower
	case ScopeURLRegex:
		if _, err := regexp.Compile(r.ScopePattern); err != nil {
			return fmt.Errorf("URL 正则无效：%w", err)
		}
	default:
		return fmt.Errorf("不支持的作用范围类型 %q（可选 exact_host、wildcard_host、url_regex）", r.ScopeType)
	}

	// Normalize and validate optional HTTP method filter.
	if len(r.Methods) > 0 {
		seen := make(map[string]struct{}, len(r.Methods))
		cleaned := make([]string, 0, len(r.Methods))
		for _, m := range r.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m == "" {
				continue
			}
			for i := 0; i < len(m); i++ {
				if m[i] < 'A' || m[i] > 'Z' {
					return fmt.Errorf("HTTP 方法 %q 无效", m)
				}
			}
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			cleaned = append(cleaned, m)
		}
		r.Methods = cleaned
	} else {
		r.Methods = nil
	}

	switch r.Section {
	case SectionRequestHeader, SectionRequestQuery, SectionRequestBody, SectionResponseHeader, SectionResponseBody:
	default:
		return fmt.Errorf("不支持的作用位置 %q", r.Section)
	}

	switch r.Action {
	case ActionAdd, ActionSet, ActionReplace, ActionRemove:
	default:
		return fmt.Errorf("不支持的动作 %q（可选 add、set、replace、remove）", r.Action)
	}

	switch r.MatchMode {
	case MatchModeString, MatchModeRegex:
	default:
		return fmt.Errorf("不支持的匹配模式 %q（可选 string、regex）", r.MatchMode)
	}

	// Clear fields unused by the selected section/action so stale credentials
	// from hidden form inputs are never persisted or compiled.
	isBody := r.Section == SectionRequestBody || r.Section == SectionResponseBody
	if isBody {
		r.MatchKey = ""
	}
	if r.Action == ActionRemove {
		r.ReplaceValue = ""
		if !isBody {
			r.MatchPattern = ""
			r.MatchMode = MatchModeString
		}
	} else if r.Action == ActionSet || r.Action == ActionAdd {
		r.MatchPattern = ""
		r.MatchMode = MatchModeString
	}

	if r.MatchMode == MatchModeRegex && r.MatchPattern != "" {
		if _, err := regexp.Compile(r.MatchPattern); err != nil {
			return fmt.Errorf("匹配正则无效：%w", err)
		}
	}

	switch r.Section {
	case SectionRequestHeader, SectionResponseHeader:
		if r.MatchKey != "" && strings.ContainsAny(r.MatchKey, " :\t\r\n") {
			return fmt.Errorf("Header 名称 %q 包含非法字符", r.MatchKey)
		}
		if r.Action != ActionReplace && r.MatchKey == "" {
			return fmt.Errorf("Header 规则的 %s 动作必须指定 Header 名称", r.Action)
		}
		if r.Action == ActionReplace && r.MatchKey == "" && r.MatchPattern == "" {
			return fmt.Errorf("Header 替换动作必须指定 Header 名称或匹配内容")
		}
	case SectionRequestQuery:
		if r.Action != ActionReplace && r.MatchKey == "" {
			return fmt.Errorf("查询参数规则的 %s 动作必须指定参数名", r.Action)
		}
		if r.Action == ActionReplace && r.MatchKey == "" && r.MatchPattern == "" {
			return fmt.Errorf("查询参数替换动作必须指定参数名或匹配内容")
		}
	case SectionRequestBody, SectionResponseBody:
		if r.Action == ActionReplace && r.MatchPattern == "" {
			return fmt.Errorf("正文替换动作必须指定匹配内容")
		}
	}

	return nil
}

// CompileRewriteRules validates, compiles, and sorts enabled rules into an
// immutable snapshot ready for atomic hot-swapping on the live proxy.
func CompileRewriteRules(rules []RewriteRule) (*compiledRuleSet, error) {
	compiled := make([]*compiledRewriteRule, 0, len(rules))
	for _, raw := range rules {
		if !raw.Enabled {
			continue
		}
		r := raw
		if err := ValidateRewriteRule(&r); err != nil {
			return nil, fmt.Errorf("规则 %q (id=%d) 无效: %w", r.Name, r.ID, err)
		}
		c := &compiledRewriteRule{
			rule:       r,
			isTaskRule: r.TaskID != nil && *r.TaskID > 0,
		}
		switch r.ScopeType {
		case ScopeExactHost:
			c.exactHasPort = strings.Contains(r.ScopePattern, ":")
		case ScopeWildcardHost:
			c.wildcardSuffix = "." + strings.TrimPrefix(r.ScopePattern, "*.")
		case ScopeURLRegex:
			re, err := regexp.Compile(r.ScopePattern)
			if err != nil {
				return nil, err
			}
			c.scopeRe = re
		}
		if len(r.Methods) > 0 {
			c.methods = make(map[string]struct{}, len(r.Methods))
			for _, m := range r.Methods {
				c.methods[m] = struct{}{}
			}
		}
		if r.MatchMode == MatchModeRegex && r.MatchPattern != "" {
			re, err := regexp.Compile(r.MatchPattern)
			if err != nil {
				return nil, err
			}
			c.matchRe = re
		}
		compiled = append(compiled, c)
	}

	// Deterministic priority order: lower priority runs first; at equal priority,
	// global rules run before task-scoped rules so task rules can override globals.
	sort.SliceStable(compiled, func(i, j int) bool {
		if compiled[i].rule.Priority != compiled[j].rule.Priority {
			return compiled[i].rule.Priority < compiled[j].rule.Priority
		}
		if compiled[i].isTaskRule != compiled[j].isTaskRule {
			return !compiled[i].isTaskRule
		}
		return compiled[i].rule.ID < compiled[j].rule.ID
	})

	set := &compiledRuleSet{}
	for _, c := range compiled {
		switch c.rule.Section {
		case SectionRequestHeader:
			set.reqHeader = append(set.reqHeader, c)
		case SectionRequestQuery:
			set.reqQuery = append(set.reqQuery, c)
		case SectionRequestBody:
			set.reqBody = append(set.reqBody, c)
		case SectionResponseHeader:
			set.respHeader = append(set.respHeader, c)
		case SectionResponseBody:
			set.respBody = append(set.respBody, c)
		}
	}
	return set, nil
}

// SetRewriteRules compiles and atomically installs a new rewrite rule snapshot
// into the running proxy. Takes effect on the next HTTP request without restart.
func (t *Traffic) SetRewriteRules(rules []RewriteRule) error {
	if t == nil {
		return nil
	}
	compiled, err := CompileRewriteRules(rules)
	if err != nil {
		return err
	}
	t.rewriter.Store(compiled)
	return nil
}

func (c *compiledRewriteRule) matches(req *mproxy.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	if len(c.methods) > 0 {
		if _, ok := c.methods[strings.ToUpper(req.Method)]; !ok {
			return false
		}
	}
	switch c.rule.ScopeType {
	case ScopeExactHost:
		if c.exactHasPort {
			return strings.ToLower(req.URL.Host) == c.rule.ScopePattern
		}
		return strings.ToLower(req.URL.Hostname()) == c.rule.ScopePattern
	case ScopeWildcardHost:
		host := strings.ToLower(req.URL.Hostname())
		return strings.HasSuffix(host, c.wildcardSuffix) && len(host) > len(c.wildcardSuffix)
	case ScopeURLRegex:
		return c.scopeRe != nil && c.scopeRe.MatchString(req.URL.String())
	default:
		return false
	}
}

func (c *compiledRewriteRule) replaceString(input string) (string, bool) {
	if c.rule.MatchMode == MatchModeRegex && c.matchRe != nil {
		out := c.matchRe.ReplaceAllString(input, c.rule.ReplaceValue)
		return out, out != input
	}
	if c.rule.MatchPattern == "" {
		return input, false
	}
	out := strings.ReplaceAll(input, c.rule.MatchPattern, c.rule.ReplaceValue)
	return out, out != input
}

func (c *compiledRewriteRule) removeString(input string) (string, bool) {
	if c.rule.MatchPattern == "" {
		return "", input != ""
	}
	if c.rule.MatchMode == MatchModeRegex && c.matchRe != nil {
		out := c.matchRe.ReplaceAllString(input, "")
		return out, out != input
	}
	out := strings.ReplaceAll(input, c.rule.MatchPattern, "")
	return out, out != input
}

func applyHeaderRule(h http.Header, c *compiledRewriteRule) {
	key := c.rule.MatchKey
	switch c.rule.Action {
	case ActionAdd:
		if key != "" && len(h.Values(key)) == 0 {
			h.Set(key, c.rule.ReplaceValue)
		}
	case ActionSet:
		if key != "" {
			h.Set(key, c.rule.ReplaceValue)
		}
	case ActionRemove:
		if key != "" {
			h.Del(key)
		}
	case ActionReplace:
		if key != "" {
			vals := h.Values(key)
			if len(vals) == 0 {
				return
			}
			if c.rule.MatchPattern == "" {
				h.Set(key, c.rule.ReplaceValue)
				return
			}
			updated := make([]string, len(vals))
			changed := false
			for i, v := range vals {
				nv, ok := c.replaceString(v)
				updated[i] = nv
				if ok {
					changed = true
				}
			}
			if changed {
				h.Del(key)
				for _, v := range updated {
					h.Add(key, v)
				}
			}
		} else if c.rule.MatchPattern != "" {
			keys := make([]string, 0, len(h))
			for k := range h {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				vals := h[k]
				changed := false
				updated := make([]string, len(vals))
				for i, v := range vals {
					nv, ok := c.replaceString(v)
					updated[i] = nv
					if ok {
						changed = true
					}
				}
				if changed {
					h[k] = updated
				}
			}
		}
	}
}

func applyQueryRule(req *mproxy.Request, c *compiledRewriteRule) {
	if req == nil || req.URL == nil {
		return
	}
	key := c.rule.MatchKey
	switch c.rule.Action {
	case ActionAdd:
		if key == "" {
			return
		}
		q := req.URL.Query()
		if !q.Has(key) {
			q.Set(key, c.rule.ReplaceValue)
			req.URL.RawQuery = q.Encode()
		}
	case ActionSet:
		if key == "" {
			return
		}
		q := req.URL.Query()
		q.Set(key, c.rule.ReplaceValue)
		req.URL.RawQuery = q.Encode()
	case ActionRemove:
		if key == "" {
			return
		}
		q := req.URL.Query()
		if q.Has(key) {
			q.Del(key)
			req.URL.RawQuery = q.Encode()
		}
	case ActionReplace:
		if key != "" {
			q := req.URL.Query()
			vals, ok := q[key]
			if !ok {
				return
			}
			if c.rule.MatchPattern == "" {
				q.Set(key, c.rule.ReplaceValue)
				req.URL.RawQuery = q.Encode()
				return
			}
			changed := false
			updated := make([]string, len(vals))
			for i, v := range vals {
				nv, did := c.replaceString(v)
				updated[i] = nv
				if did {
					changed = true
				}
			}
			if changed {
				q[key] = updated
				req.URL.RawQuery = q.Encode()
			}
		} else if c.rule.MatchPattern != "" {
			if nv, ok := c.replaceString(req.URL.RawQuery); ok {
				req.URL.RawQuery = nv
			}
		}
	}
}

func applyBodyRules(body []byte, hdr http.Header, decodeFn func() ([]byte, error), rules []*compiledRewriteRule) ([]byte, bool) {
	if len(rules) == 0 {
		return body, false
	}
	ct := hdr.Get("Content-Type")
	if isBinaryContentType(ct) {
		return body, false
	}
	if len(body) > maxRewriteBodySize {
		return body, false
	}

	enc := strings.ToLower(strings.TrimSpace(hdr.Get("Content-Encoding")))
	working := body
	wasCompressed := enc != "" && enc != "identity"
	if wasCompressed {
		decoded, err := decodeFn()
		if err != nil {
			// Unsupported or corrupt encoding: skip safely to avoid payload corruption.
			return body, false
		}
		if len(decoded) > maxRewriteBodySize {
			return body, false
		}
		working = decoded
	}

	// Guard against unlabeled binary payloads.
	if bytes.IndexByte(working, 0) >= 0 || (ct == "" && len(working) > 0 && !utf8.Valid(working)) {
		return body, false
	}

	text := string(working)
	modified := false
	for _, c := range rules {
		switch c.rule.Action {
		case ActionSet:
			if text != c.rule.ReplaceValue {
				text = c.rule.ReplaceValue
				modified = true
			}
		case ActionAdd:
			if c.rule.ReplaceValue != "" {
				text += c.rule.ReplaceValue
				modified = true
			}
		case ActionReplace:
			if nv, ok := c.replaceString(text); ok {
				text = nv
				modified = true
			}
		case ActionRemove:
			if nv, ok := c.removeString(text); ok {
				text = nv
				modified = true
			}
		}
	}
	if !modified {
		return body, false
	}
	out := []byte(text)
	if wasCompressed {
		hdr.Del("Content-Encoding")
	}
	hdr.Del("Transfer-Encoding")
	hdr.Set("Content-Length", strconv.Itoa(len(out)))
	return out, true
}

func isBinaryContentType(rawCT string) bool {
	rawCT = strings.TrimSpace(rawCT)
	if rawCT == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(rawCT)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(rawCT, ";")[0]))
	}
	mt = strings.ToLower(mt)
	if strings.HasPrefix(mt, "text/") {
		return false
	}
	switch mt {
	case "application/json", "application/xml", "application/xhtml+xml",
		"application/javascript", "application/x-javascript", "application/ecmascript",
		"application/x-www-form-urlencoded", "application/graphql", "application/sql",
		"application/yaml", "application/x-yaml":
		return false
	}
	if strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml") {
		return false
	}
	for _, prefix := range []string{"image/", "video/", "audio/", "font/", "multipart/"} {
		if strings.HasPrefix(mt, prefix) {
			return true
		}
	}
	switch mt {
	case "application/octet-stream", "application/pdf", "application/zip",
		"application/gzip", "application/x-gzip", "application/x-tar",
		"application/x-7z-compressed", "application/x-rar-compressed",
		"application/wasm", "application/grpc", "application/protobuf",
		"application/x-protobuf", "application/java-archive":
		return true
	}
	return false
}

// rewriter is the go-mitmproxy addon that applies host-scoped match-and-replace
// rules before sink records the exchange.
type rewriter struct {
	mproxy.BaseAddon
	t *Traffic
}

func (rw *rewriter) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	set := rw.t.rewriter.Load()
	if set == nil || (len(set.reqHeader) == 0 && len(set.reqQuery) == 0) {
		return
	}
	if len(set.reqHeader) > 0 {
		if f.Request.Header == nil {
			f.Request.Header = http.Header{}
		}
		for _, c := range set.reqHeader {
			if c.matches(f.Request) {
				applyHeaderRule(f.Request.Header, c)
			}
		}
	}
	if len(set.reqQuery) > 0 {
		for _, c := range set.reqQuery {
			if c.matches(f.Request) {
				applyQueryRule(f.Request, c)
			}
		}
	}
}

func (rw *rewriter) Request(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	set := rw.t.rewriter.Load()
	if set == nil || len(set.reqBody) == 0 {
		return
	}
	var matching []*compiledRewriteRule
	for _, c := range set.reqBody {
		if c.matches(f.Request) {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		return
	}
	if f.Request.Header == nil {
		f.Request.Header = http.Header{}
	}
	if newBody, ok := applyBodyRules(f.Request.Body, f.Request.Header, f.Request.DecodedBody, matching); ok {
		f.Request.Body = newBody
	}
}

func (rw *rewriter) Responseheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	set := rw.t.rewriter.Load()
	if set == nil || len(set.respHeader) == 0 {
		return
	}
	if f.Response.Header == nil {
		f.Response.Header = http.Header{}
	}
	for _, c := range set.respHeader {
		if c.matches(f.Request) {
			applyHeaderRule(f.Response.Header, c)
		}
	}
}

func (rw *rewriter) Response(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	set := rw.t.rewriter.Load()
	if set == nil || len(set.respBody) == 0 {
		return
	}
	var matching []*compiledRewriteRule
	for _, c := range set.respBody {
		if c.matches(f.Request) {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		return
	}
	if f.Response.Header == nil {
		f.Response.Header = http.Header{}
	}
	if newBody, ok := applyBodyRules(f.Response.Body, f.Response.Header, f.Response.DecodedBody, matching); ok {
		f.Response.Body = newBody
	}
}
