package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func TestMaskAndResolveProxyURL(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "empty",
			raw:  "",
			want: "",
		},
		{
			name: "http user and pass",
			raw:  "http://syn-user:syn-pass-placeholder@proxy.example.invalid:8080",
			want: "http://***:***@proxy.example.invalid:8080",
		},
		{
			name: "socks5 user and pass",
			raw:  "socks5://syn-user:syn-pass@proxy.example.invalid:1080",
			want: "socks5://***:***@proxy.example.invalid:1080",
		},
		{
			name: "username only",
			raw:  "http://syn-user@proxy.example.invalid:8080",
			want: "http://***:***@proxy.example.invalid:8080",
		},
		{
			name: "no userinfo",
			raw:  "http://proxy.example.invalid:8080",
			want: "http://proxy.example.invalid:8080",
		},
		{
			name: "invalid syntax with credentials",
			raw:  "http://syn-user:syn-pass@bad host:8080",
			want: notify.MaskedPrefix,
		},
		{
			name: "schemeless userinfo",
			raw:  "syn-user:syn-pass@proxy.example.invalid:8080",
			want: notify.MaskedPrefix,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskProxyURL(tc.raw)
			if got != tc.want {
				t.Fatalf("maskProxyURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if strings.Contains(got, "syn-user") || strings.Contains(got, "syn-pass") {
				t.Fatalf("maskProxyURL(%q) leaked credential in %q", tc.raw, got)
			}
		})
	}

	const stored = "http://syn-user:syn-pass-placeholder@proxy.example.invalid:8080"
	const masked = "http://***:***@proxy.example.invalid:8080"

	if got := resolveProxyURL(masked, stored); got != stored {
		t.Fatalf("resolveProxyURL(masked, stored) = %q, want %q", got, stored)
	}
	if got := resolveProxyURL("", stored); got != "" {
		t.Fatalf("resolveProxyURL(empty, stored) = %q, want empty", got)
	}
	const moved = "http://***:***@attacker.example.invalid:8080"
	if got := resolveProxyURL(moved, stored); got != moved {
		t.Fatalf("resolveProxyURL(moved, stored) = %q, want %q", got, moved)
	}
}

func TestLLMProxyMaskingAndTestEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	var (
		mu          sync.Mutex
		gotAuthHdrs []string
	)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuthHdrs = append(gotAuthHdrs, r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	t.Cleanup(proxySrv.Close)

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, string, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		raw := rec.Body.String()
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, raw, out
	}

	proxyHost := strings.TrimPrefix(proxySrv.URL, "http://")
	realProxy := "http://syn-user:syn-pass-placeholder@" + proxyHost
	wantMasked := "http://***:***@" + proxyHost
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("syn-user:syn-pass-placeholder"))

	// Save LLM config with credentialed proxy.
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE base_url = 'http://llm.example.invalid/v1'`)
	})
	code, raw, out := do("POST", "/api/llm", map[string]any{
		"provider": "openai",
		"model":    "gpt-4o",
		"base_url": "http://llm.example.invalid/v1",
		"proxy":    realProxy,
		"api_key":  "sk-syn-llm-key",
	})
	if code != 200 {
		t.Fatalf("POST /api/llm: %d %s", code, raw)
	}
	if out["proxy"] != wantMasked {
		t.Fatalf("POST /api/llm proxy = %v, want %q", out["proxy"], wantMasked)
	}
	if strings.Contains(raw, "syn-user") || strings.Contains(raw, "syn-pass-placeholder") {
		t.Fatalf("POST /api/llm leaked proxy credentials: %s", raw)
	}

	// GET /api/llm returns redacted proxy.
	code, raw, out = do("GET", "/api/llm", nil)
	if code != 200 {
		t.Fatalf("GET /api/llm: %d %s", code, raw)
	}
	if out["proxy"] != wantMasked {
		t.Fatalf("GET /api/llm proxy = %v, want %q", out["proxy"], wantMasked)
	}
	if strings.Contains(raw, "syn-user") || strings.Contains(raw, "syn-pass-placeholder") {
		t.Fatalf("GET /api/llm leaked proxy credentials: %s", raw)
	}

	// Re-saving via POST /api/llm with redacted proxy preserves stored proxy credentials.
	code, raw, out = do("POST", "/api/llm", map[string]any{
		"provider": "openai",
		"model":    "gpt-4o",
		"base_url": "http://llm.example.invalid/v1",
		"proxy":    wantMasked,
	})
	if code != 200 {
		t.Fatalf("POST /api/llm round-trip: %d %s", code, raw)
	}
	if out["proxy"] != wantMasked {
		t.Fatalf("POST /api/llm round-trip proxy = %v, want %q", out["proxy"], wantMasked)
	}
	s.cfgMu.Lock()
	storedProxy := s.llmCfg.Proxy
	s.cfgMu.Unlock()
	if storedProxy != realProxy {
		t.Fatalf("s.llmCfg.Proxy = %q, want %q", storedProxy, realProxy)
	}

	// POST /api/llm/test with redacted proxy restores stored proxy credentials.
	streamOff := false
	code, raw, _ = do("POST", "/api/llm/test", map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"base_url":  "http://llm.example.invalid/v1",
		"proxy":     wantMasked,
		"streaming": &streamOff,
	})
	if code != 200 {
		t.Fatalf("POST /api/llm/test: %d %s", code, raw)
	}
	mu.Lock()
	hdrs := append([]string(nil), gotAuthHdrs...)
	mu.Unlock()
	if len(hdrs) == 0 || hdrs[len(hdrs)-1] != wantAuth {
		t.Fatalf("testLLM proxy Proxy-Authorization = %v, want %q", hdrs, wantAuth)
	}
}

func TestSettingsProxyMaskingAndWebSearchTest(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	// Save original settings to restore after test.
	origGlobal := m.GlobalProxy()
	origOn, origBackend, origBrave, origTavily, origWSProxy := m.WebSearch()
	t.Cleanup(func() {
		_ = m.SetGlobalProxy(origGlobal)
		_ = m.SetWebSearch(origOn, origBackend, &origBrave, &origTavily, &origWSProxy)
	})

	var (
		mu          sync.Mutex
		gotAuthHdrs []string
	)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuthHdrs = append(gotAuthHdrs, r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxySrv.Close)

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, string, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		raw := rec.Body.String()
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, raw, out
	}

	proxyHost := strings.TrimPrefix(proxySrv.URL, "http://")
	realGlobal := "http://syn-global:syn-global-pass@" + proxyHost
	wantGlobalMasked := "http://***:***@" + proxyHost
	realWS := "http://syn-ws:syn-ws-pass@" + proxyHost
	wantWSMasked := "http://***:***@" + proxyHost
	wantWSAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("syn-ws:syn-ws-pass"))

	// PUT /api/settings with credentialed proxies returns masked proxies.
	code, raw, out := do("PUT", "/api/settings", map[string]any{
		"global_proxy":         realGlobal,
		"web_search_enabled":   true,
		"web_search_backend":   "brave-free",
		"brave_search_api_key": "syn-brave-key",
		"web_search_proxy":     realWS,
	})
	if code != 200 {
		t.Fatalf("PUT /api/settings: %d %s", code, raw)
	}
	if out["global_proxy"] != wantGlobalMasked || out["web_search_proxy"] != wantWSMasked {
		t.Fatalf("PUT /api/settings proxies = (%v, %v), want (%q, %q)",
			out["global_proxy"], out["web_search_proxy"], wantGlobalMasked, wantWSMasked)
	}
	if strings.Contains(raw, "syn-global") || strings.Contains(raw, "syn-ws") {
		t.Fatalf("PUT /api/settings leaked proxy credentials: %s", raw)
	}

	// GET /api/settings returns masked proxies.
	code, raw, out = do("GET", "/api/settings", nil)
	if code != 200 {
		t.Fatalf("GET /api/settings: %d %s", code, raw)
	}
	if out["global_proxy"] != wantGlobalMasked || out["web_search_proxy"] != wantWSMasked {
		t.Fatalf("GET /api/settings proxies = (%v, %v), want (%q, %q)",
			out["global_proxy"], out["web_search_proxy"], wantGlobalMasked, wantWSMasked)
	}
	if strings.Contains(raw, "syn-global") || strings.Contains(raw, "syn-ws") {
		t.Fatalf("GET /api/settings leaked proxy credentials: %s", raw)
	}

	// Round-trip PUT /api/settings with redacted proxies preserves stored credentials.
	code, raw, _ = do("PUT", "/api/settings", map[string]any{
		"global_proxy":     wantGlobalMasked,
		"web_search_proxy": wantWSMasked,
	})
	if code != 200 {
		t.Fatalf("PUT /api/settings round-trip: %d %s", code, raw)
	}
	if got := m.GlobalProxy(); got != realGlobal {
		t.Fatalf("m.GlobalProxy() = %q, want %q", got, realGlobal)
	}
	_, _, _, _, gotWS := m.WebSearch()
	if gotWS != realWS {
		t.Fatalf("m.WebSearch() proxy = %q, want %q", gotWS, realWS)
	}

	// POST /api/settings/web-search/test with redacted proxy uses stored credentials.
	code, raw, _ = do("POST", "/api/settings/web-search/test", map[string]any{
		"web_search_backend": "brave-free",
		"web_search_proxy":   wantWSMasked,
	})
	if code != 200 {
		t.Fatalf("POST /api/settings/web-search/test: %d %s", code, raw)
	}
	mu.Lock()
	hdrs := append([]string(nil), gotAuthHdrs...)
	mu.Unlock()
	if len(hdrs) == 0 || hdrs[len(hdrs)-1] != wantWSAuth {
		t.Fatalf("testWebSearch proxy Proxy-Authorization = %v, want %q", hdrs, wantWSAuth)
	}
}
