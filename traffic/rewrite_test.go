package traffic

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestValidateRewriteRule(t *testing.T) {
	valid := []RewriteRule{
		{
			Name: "auth", ScopeType: ScopeExactHost, ScopePattern: "api.acme.com",
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Authorization", ReplaceValue: "Bearer tok",
		},
		{
			Name: "hostport", ScopeType: ScopeExactHost, ScopePattern: "127.0.0.1:8080",
			Section: SectionRequestHeader, Action: ActionAdd, MatchKey: "X-Bug-Bounty", ReplaceValue: "res-01",
		},
		{
			Name: "wildcard", ScopeType: ScopeWildcardHost, ScopePattern: "*.acme.com",
			Methods: []string{"get", "POST"},
			Section: SectionRequestQuery, Action: ActionSet, MatchKey: "debug", ReplaceValue: "1",
		},
		{
			Name: "url-regex", ScopeType: ScopeURLRegex, ScopePattern: `^https?://api\.acme\.com/v\d+/`,
			Section: SectionResponseBody, Action: ActionReplace, MatchMode: MatchModeRegex, MatchPattern: `foo-\d+`, ReplaceValue: "bar",
		},
		{
			Name: "remove-csp", ScopeType: ScopeExactHost, ScopePattern: "www.acme.com",
			Section: SectionResponseHeader, Action: ActionRemove, MatchKey: "Content-Security-Policy",
		},
	}
	for _, r := range valid {
		cp := r
		if err := ValidateRewriteRule(&cp); err != nil {
			t.Errorf("ValidateRewriteRule(%q) unexpected error: %v", r.Name, err)
		}
	}

	invalid := []struct {
		name string
		rule RewriteRule
	}{
		{"missing scope", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
		{"wildcard in exact host", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "*.acme.com", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
		{"bare wildcard", RewriteRule{ScopeType: ScopeWildcardHost, ScopePattern: "*", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
		{"empty wildcard suffix", RewriteRule{ScopeType: ScopeWildcardHost, ScopePattern: "*.", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
		{"bad url regex", RewriteRule{ScopeType: ScopeURLRegex, ScopePattern: "[invalid(", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
		{"bad match regex", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "api.acme.com", Section: SectionResponseBody, Action: ActionReplace, MatchMode: MatchModeRegex, MatchPattern: "[invalid("}},
		{"missing header name", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "api.acme.com", Section: SectionRequestHeader, Action: ActionSet, MatchKey: ""}},
		{"bad header name", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "api.acme.com", Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Bad:Header"}},
		{"missing body match pattern", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "api.acme.com", Section: SectionResponseBody, Action: ActionReplace, MatchPattern: ""}},
		{"bad method", RewriteRule{ScopeType: ScopeExactHost, ScopePattern: "api.acme.com", Methods: []string{"GET/1"}, Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-A"}},
	}
	for _, tc := range invalid {
		cp := tc.rule
		if err := ValidateRewriteRule(&cp); err == nil {
			t.Errorf("ValidateRewriteRule(%s) expected error, got nil", tc.name)
		}
	}
}

func TestRewriteRuleHostScopingStrictness(t *testing.T) {
	set, err := CompileRewriteRules([]RewriteRule{
		{
			ID: 1, Name: "exact", Priority: 10, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: "api.acme.com",
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Authorization", ReplaceValue: "Bearer secret",
		},
		{
			ID: 2, Name: "wild", Priority: 20, Enabled: true,
			ScopeType: ScopeWildcardHost, ScopePattern: "*.acme.com",
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-Bounty", ReplaceValue: "ok",
		},
		{
			ID: 3, Name: "post-only", Priority: 30, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: "api.acme.com",
			Methods: []string{"POST"},
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "X-Post", ReplaceValue: "yes",
		},
	})
	if err != nil {
		t.Fatalf("CompileRewriteRules: %v", err)
	}

	makeReq := func(method, rawURL string) *mproxy.Request {
		u, _ := url.Parse(rawURL)
		return &mproxy.Request{Method: method, URL: u, Header: http.Header{}}
	}

	// Out-of-scope and suffix-spoofing hosts must NEVER match.
	for _, u := range []string{
		"https://other.example.com/v1",
		"https://evilacme.com/v1",
		"https://acme.com.evil.com/v1",
		"https://acme.com/v1", // bare apex is not a subdomain of *.acme.com
	} {
		req := makeReq("POST", u)
		for _, c := range set.reqHeader {
			if c.matches(req) {
				t.Errorf("rule %q unexpectedly matched out-of-scope URL %s", c.rule.Name, u)
			}
		}
	}

	// In-scope GET api.acme.com matches exact + wildcard, NOT post-only.
	getReq := makeReq("GET", "https://api.acme.com/users")
	if !set.reqHeader[0].matches(getReq) {
		t.Error("expected exact rule to match api.acme.com")
	}
	if !set.reqHeader[1].matches(getReq) {
		t.Error("expected wildcard rule to match api.acme.com")
	}
	if set.reqHeader[2].matches(getReq) {
		t.Error("expected POST-only rule NOT to match GET api.acme.com")
	}

	// In-scope POST api.acme.com matches post-only too.
	postReq := makeReq("POST", "https://api.acme.com/users")
	if !set.reqHeader[2].matches(postReq) {
		t.Error("expected POST-only rule to match POST api.acme.com")
	}
}

func TestRewriteLiveProxyEndToEnd(t *testing.T) {
	// Start an upstream HTTP server that echoes headers, query, and body,
	// and optionally returns gzip or binary payloads.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("X-Upstream", "orig")

		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte("hello STAGING_MARKER world"))
			_ = gz.Close()
			_, _ = w.Write(buf.Bytes())
		case "/binary":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("\x89PNG\r\n\x1a\nSTAGING_MARKER"))
		case "/large":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bytes.Repeat([]byte("STAGING_MARKER"), (maxRewriteBodySize/len("STAGING_MARKER"))+10))
		default:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "auth=%s|bounty=%s|existing=%s|q=%s|reqbody=%s|marker=STAGING_MARKER",
				r.Header.Get("Authorization"),
				r.Header.Get("X-Bug-Bounty"),
				r.Header.Get("X-Existing"),
				r.URL.RawQuery,
				string(body),
			)
		}
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	// Pick a free loopback port for the embedded MITM proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()

	// Wait until proxy accepts connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			DisableCompression: true, // observe raw Content-Encoding handling
		},
		Timeout: 5 * time.Second,
	}

	taskID := int64(7)
	rules := []RewriteRule{
		{
			ID: 1, Name: "set auth", Priority: 10, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Authorization", ReplaceValue: "Bearer v1",
		},
		{
			ID: 2, Name: "add bounty", Priority: 20, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestHeader, Action: ActionAdd, MatchKey: "X-Bug-Bounty", ReplaceValue: "researcher-01",
		},
		{
			ID: 3, Name: "add existing (no overwrite)", Priority: 25, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestHeader, Action: ActionAdd, MatchKey: "X-Existing", ReplaceValue: "should-not-overwrite",
		},
		{
			ID: 4, Name: "add query", Priority: 30, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestQuery, Action: ActionSet, MatchKey: "env", ReplaceValue: "test",
		},
		{
			ID: 5, Name: "replace req body", Priority: 40, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestBody, Action: ActionReplace, MatchMode: MatchModeString, MatchPattern: "OLD", ReplaceValue: "NEW_LONGER",
		},
		{
			ID: 6, Name: "remove csp", Priority: 50, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionResponseHeader, Action: ActionRemove, MatchKey: "Content-Security-Policy",
		},
		{
			ID: 7, Name: "replace resp body", Priority: 60, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionResponseBody, Action: ActionReplace, MatchMode: MatchModeString, MatchPattern: "STAGING_MARKER", ReplaceValue: "REPLACED",
		},
		{
			ID: 8, TaskID: &taskID, Name: "task override auth", Priority: 10, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: upstreamURL.Host,
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Authorization", ReplaceValue: "Bearer task-v1",
		},
		{
			ID: 9, Name: "out-of-scope secret", Priority: 5, Enabled: true,
			ScopeType: ScopeExactHost, ScopePattern: "other.example.com",
			Section: SectionRequestHeader, Action: ActionSet, MatchKey: "Authorization", ReplaceValue: "Bearer LEAKED",
		},
	}
	if err := tr.SetRewriteRules(rules); err != nil {
		t.Fatalf("SetRewriteRules: %v", err)
	}

	// 1. Standard request: headers, query, req body, resp header, resp body, and task priority override.
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/echo?a=1", strings.NewReader("payload=OLD"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Existing", "keep-me")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	bodyStr := string(bodyBytes)

	if !strings.Contains(bodyStr, "auth=Bearer task-v1") {
		t.Errorf("expected task-scoped auth override, got %q", bodyStr)
	}
	if !strings.Contains(bodyStr, "bounty=researcher-01") {
		t.Errorf("expected X-Bug-Bounty injected, got %q", bodyStr)
	}
	if !strings.Contains(bodyStr, "existing=keep-me") {
		t.Errorf("expected ActionAdd not to overwrite existing header, got %q", bodyStr)
	}
	if !strings.Contains(bodyStr, "env=test") {
		t.Errorf("expected query param env=test, got %q", bodyStr)
	}
	if !strings.Contains(bodyStr, "reqbody=payload=NEW_LONGER") {
		t.Errorf("expected request body rewritten with updated Content-Length, got %q", bodyStr)
	}
	if !strings.Contains(bodyStr, "marker=REPLACED") {
		t.Errorf("expected response body rewritten, got %q", bodyStr)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != "" {
		t.Errorf("expected CSP header removed, got %q", got)
	}

	// 2. Gzip response body rewriting safely decodes, rewrites, strips Content-Encoding, updates Content-Length.
	gzResp, err := client.Get(upstream.URL + "/gzip")
	if err != nil {
		t.Fatalf("client.Get(/gzip): %v", err)
	}
	gzBody, _ := io.ReadAll(gzResp.Body)
	_ = gzResp.Body.Close()
	if string(gzBody) != "hello REPLACED world" {
		t.Errorf("gzip rewritten body = %q, want %q", string(gzBody), "hello REPLACED world")
	}
	if ce := gzResp.Header.Get("Content-Encoding"); ce != "" {
		t.Errorf("expected Content-Encoding cleared after rewrite, got %q", ce)
	}

	// 3. Binary content-type is skipped without corruption.
	binResp, err := client.Get(upstream.URL + "/binary")
	if err != nil {
		t.Fatalf("client.Get(/binary): %v", err)
	}
	binBody, _ := io.ReadAll(binResp.Body)
	_ = binResp.Body.Close()
	if !strings.Contains(string(binBody), "STAGING_MARKER") {
		t.Errorf("binary response should NOT be rewritten, got %q", string(binBody))
	}

	// 4. Oversized body (>2MiB) is skipped safely.
	largeResp, err := client.Get(upstream.URL + "/large")
	if err != nil {
		t.Fatalf("client.Get(/large): %v", err)
	}
	largeBody, _ := io.ReadAll(largeResp.Body)
	_ = largeResp.Body.Close()
	if !bytes.Contains(largeBody, []byte("STAGING_MARKER")) {
		t.Error("oversized response should NOT be rewritten")
	}

	// 5. Verify Traffic recorder stored the rewritten request headers for auditability.
	if err := tr.Flush(); err != nil {
		t.Fatalf("tr.Flush: %v", err)
	}
	exchanges, _, err := tr.Page(PageQuery{Host: upstreamURL.Hostname(), Method: "POST", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(exchanges) == 0 {
		t.Fatalf("tr.Page: err=%v len=%d", err, len(exchanges))
	}
	rawReq, _, err := tr.Get(exchanges[0].ID)
	if err != nil {
		t.Fatalf("tr.Get: %v", err)
	}
	if !strings.Contains(rawReq, "Authorization: Bearer task-v1") {
		t.Errorf("recorded request should contain rewritten Authorization header, got:\n%s", rawReq)
	}

	// 6. Hot reload: disable all rules and verify immediate effect on next request without restart.
	if err := tr.SetRewriteRules(nil); err != nil {
		t.Fatalf("SetRewriteRules(nil): %v", err)
	}
	resp2, err := client.Get(upstream.URL + "/echo")
	if err != nil {
		t.Fatalf("client.Get after disable: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if strings.Contains(string(body2), "Bearer") || strings.Contains(string(body2), "researcher-01") {
		t.Errorf("disabled rules should stop rewriting immediately, got %q", string(body2))
	}
	if !strings.Contains(string(body2), "marker=STAGING_MARKER") {
		t.Errorf("disabled body rule should leave marker intact, got %q", string(body2))
	}
}

func TestValidateRewriteRuleClearsUnusedFields(t *testing.T) {
	// Action "remove" on header clears stale replace_value, match_pattern, and resets match_mode.
	removeRule := RewriteRule{
		ScopeType:    ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      SectionRequestHeader,
		Action:       ActionRemove,
		MatchKey:     "Authorization",
		MatchMode:    MatchModeRegex,
		MatchPattern: "SYNTHETIC_OLD_PATTERN_.*",
		ReplaceValue: "SYNTHETIC_STALE_TOKEN_PLACEHOLDER",
	}
	if err := ValidateRewriteRule(&removeRule); err != nil {
		t.Fatalf("ValidateRewriteRule(remove): %v", err)
	}
	if removeRule.ReplaceValue != "" || removeRule.MatchPattern != "" || removeRule.MatchMode != MatchModeString {
		t.Fatalf("remove rule did not clear unused fields: hasReplace=%v hasPattern=%v matchMode=%q",
			removeRule.ReplaceValue != "", removeRule.MatchPattern != "", removeRule.MatchMode)
	}

	// Action "set" clears stale match_pattern and resets match_mode while keeping replace_value.
	const syntheticSetVal = "SYNTHETIC_SET_PLACEHOLDER_001"
	setRule := RewriteRule{
		ScopeType:    ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      SectionRequestHeader,
		Action:       ActionSet,
		MatchKey:     "Cookie",
		MatchMode:    MatchModeRegex,
		MatchPattern: "[not-even-valid-regex",
		ReplaceValue: syntheticSetVal,
	}
	if err := ValidateRewriteRule(&setRule); err != nil {
		t.Fatalf("ValidateRewriteRule(set): %v", err)
	}
	if setRule.MatchPattern != "" || setRule.MatchMode != MatchModeString || setRule.ReplaceValue != syntheticSetVal {
		t.Fatalf("set rule did not normalize unused fields: hasPattern=%v matchMode=%q valuePreserved=%v",
			setRule.MatchPattern != "", setRule.MatchMode, setRule.ReplaceValue == syntheticSetVal)
	}

	// Body section clears stale match_key.
	bodyRule := RewriteRule{
		ScopeType:    ScopeExactHost,
		ScopePattern: "api.example.test",
		Section:      SectionRequestBody,
		Action:       ActionReplace,
		MatchKey:     "Authorization",
		MatchMode:    MatchModeString,
		MatchPattern: "SYNTHETIC_BODY_OLD",
		ReplaceValue: "SYNTHETIC_BODY_NEW",
	}
	if err := ValidateRewriteRule(&bodyRule); err != nil {
		t.Fatalf("ValidateRewriteRule(body): %v", err)
	}
	if bodyRule.MatchKey != "" {
		t.Fatalf("body rule did not clear match_key: matchKeyEmpty=%v", bodyRule.MatchKey == "")
	}
}
