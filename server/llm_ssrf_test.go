package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

func TestSameLLMOriginAndProxyNormalization(t *testing.T) {
	cases := []struct {
		name        string
		reqProv     string
		reqBase     string
		reqProxy    string
		storedProv  string
		storedBase  string
		storedProxy string
		wantMatch   bool
	}{
		{
			name:       "openai trailing slash and chat completions suffix",
			reqProv:    "openai",
			reqBase:    "https://api.openai.com/v1/chat/completions/",
			storedProv: "openai",
			storedBase: "https://api.openai.com/v1",
			wantMatch:  true,
		},
		{
			name:       "openai empty base_url matches default",
			reqProv:    "openai",
			reqBase:    "",
			storedProv: "openai",
			storedBase: "https://api.openai.com:443/v1",
			wantMatch:  true,
		},
		{
			name:       "openai-responses suffix normalized",
			reqProv:    "openai-responses",
			reqBase:    "https://gateway.example.com/v1/responses",
			storedProv: "openai-responses",
			storedBase: "https://gateway.example.com/v1/",
			wantMatch:  true,
		},
		{
			name:       "anthropic v1/messages and /anthropic suffix normalized",
			reqProv:    "anthropic",
			reqBase:    "https://api.deepseek.com/anthropic/v1/messages",
			storedProv: "anthropic",
			storedBase: "https://api.deepseek.com/anthropic",
			wantMatch:  true,
		},
		{
			name:       "different host rejected",
			reqProv:    "openai",
			reqBase:    "https://attacker.example.com/v1",
			storedProv: "openai",
			storedBase: "https://api.openai.com/v1",
			wantMatch:  false,
		},
		{
			name:       "scheme downgrade rejected",
			reqProv:    "openai",
			reqBase:    "http://api.openai.com/v1",
			storedProv: "openai",
			storedBase: "https://api.openai.com/v1",
			wantMatch:  false,
		},
		{
			name:       "different port rejected",
			reqProv:    "openai",
			reqBase:    "https://api.openai.com:8443/v1",
			storedProv: "openai",
			storedBase: "https://api.openai.com/v1",
			wantMatch:  false,
		},
		{
			name:        "added proxy rejected",
			reqProv:     "openai",
			reqBase:     "https://api.openai.com/v1",
			reqProxy:    "http://proxy.example.com:8080",
			storedProv:  "openai",
			storedBase:  "https://api.openai.com/v1",
			storedProxy: "",
			wantMatch:   false,
		},
		{
			name:        "changed proxy rejected",
			reqProv:     "openai",
			reqBase:     "https://api.openai.com/v1",
			reqProxy:    "http://evil-proxy.example.com:8080",
			storedProv:  "openai",
			storedBase:  "https://api.openai.com/v1",
			storedProxy: "http://good-proxy.example.com:8080",
			wantMatch:   false,
		},
		{
			name:        "matching proxy with default port normalization",
			reqProv:     "openai",
			reqBase:     "https://api.openai.com/v1",
			reqProxy:    "http://proxy.example.com/",
			storedProv:  "openai",
			storedBase:  "https://api.openai.com/v1",
			storedProxy: "http://proxy.example.com:80",
			wantMatch:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sameLLMOriginAndProxy(tc.reqProv, tc.reqBase, tc.reqProxy, tc.storedProv, tc.storedBase, tc.storedProxy)
			if got != tc.wantMatch {
				t.Fatalf("sameLLMOriginAndProxy() = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

// Case 1: testLLM must not send stored s.llmCfg.APIKey to a different base_url or proxy,
// and must block loopback targets by default.
func TestTestLLMOriginBindingAndSSRFGuard(t *testing.T) {
	t.Setenv(agent.AllowLocalTargetsEnv, "")

	const canaryKey = "sk-canary-writeonly-llm-key-001"
	var (
		mu       sync.Mutex
		gotAuths []string
		hits     atomic.Int32
	)
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer trap.Close()

	s := &Server{llmCfg: agent.Config{
		Format:  llm.FormatOpenAI,
		BaseURL: "https://api.openai.com/v1",
		APIKey:  canaryKey,
		Model:   "gpt-4o",
	}}

	postTest := func(payload map[string]any) map[string]any {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(b))
		rec := httptest.NewRecorder()
		s.testLLM(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode testLLM response %q: %v", rec.Body.String(), err)
		}
		return out
	}

	// 1a. Blank api_key with changed base_url (loopback) must not reuse stored key or dial trap.
	out := postTest(map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"base_url":  trap.URL + "/v1",
		"streaming": false,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false when base_url differs with blank api_key, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("trap received %d requests, want 0 (auths=%v)", hits.Load(), gotAuths)
	}

	// 1b. Even with ARTEX_LLM_ALLOW_LOCAL=1, blank api_key with changed base_url must NOT send canaryKey.
	t.Setenv(agent.AllowLocalTargetsEnv, "1")
	out = postTest(map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"base_url":  trap.URL + "/v1",
		"streaming": false,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false when base_url differs even with allow-local, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("trap received %d requests with changed base_url, want 0", hits.Load())
	}

	// 1c. Explicit api_key with loopback base_url must still be blocked when ARTEX_LLM_ALLOW_LOCAL is unset.
	t.Setenv(agent.AllowLocalTargetsEnv, "")
	out = postTest(map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"api_key":   "sk-inert-probe-key",
		"base_url":  trap.URL + "/v1",
		"streaming": false,
	})
	if out["ok"] != false {
		t.Fatalf("expected loopback target to be blocked by default, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback trap dialed %d times by default, want 0", hits.Load())
	}

	// 1d. Blank api_key with changed proxy must NOT reuse stored key.
	t.Setenv(agent.AllowLocalTargetsEnv, "1")
	out = postTest(map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"base_url":  "https://api.openai.com/v1",
		"proxy":     trap.URL,
		"streaming": false,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false when proxy differs with blank api_key, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("proxy trap received %d requests when proxy changed, want 0", hits.Load())
	}

	// 1e. Unchanged origin (with /chat/completions suffix) and unchanged proxy reuses stored key when local allowed.
	sLocal := &Server{llmCfg: agent.Config{
		Format:  llm.FormatOpenAI,
		BaseURL: trap.URL + "/v1",
		APIKey:  canaryKey,
		Model:   "gpt-4o",
	}}
	b, _ := json.Marshal(map[string]any{
		"provider":  "openai",
		"model":     "gpt-4o",
		"base_url":  trap.URL + "/v1/chat/completions/",
		"streaming": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	sLocal.testLLM(rec, req)
	var okOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &okOut)
	if okOut["ok"] != true {
		t.Fatalf("expected unchanged origin testLLM to succeed, got %v", okOut)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotAuths) != 1 || gotAuths[0] != "Bearer "+canaryKey {
		t.Fatalf("expected stored canary key to be sent to matching origin, got %v", gotAuths)
	}
}

// Case 2: pgListModels must not dial loopback by default, must not echo non-200
// response bodies, must refuse cross-origin redirects, and must enforce origin binding.
func TestPGListModelsSSRFAndNoBodyEcho(t *testing.T) {
	t.Setenv(agent.AllowLocalTargetsEnv, "")

	const secretBody = "TOP-SECRET-INTERNAL-ADMIN-TOKEN-999"
	var hits atomic.Int32
	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(secretBody))
	}))
	defer internalSrv.Close()

	s := &Server{llmCfg: agent.Config{
		Format:  llm.FormatOpenAI,
		BaseURL: "https://api.openai.com/v1",
		APIKey:  "sk-canary-writeonly-models-key",
		Model:   "gpt-4o",
	}}

	postModels := func(payload map[string]any) (string, map[string]any) {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(b))
		rec := httptest.NewRecorder()
		s.pgListModels(rec, req)
		raw := rec.Body.String()
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode pgListModels response %q: %v", raw, err)
		}
		return raw, out
	}

	// 2a. Explicit api_key targeting loopback must be blocked before dialing and echo nothing.
	raw, out := postModels(map[string]any{
		"provider": "openai",
		"api_key":  "sk-inert-probe-key",
		"base_url": internalSrv.URL + "/v1",
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false for loopback target, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback target was dialed %d times, want 0", hits.Load())
	}
	if strings.Contains(raw, secretBody) {
		t.Fatalf("pgListModels leaked response body: %s", raw)
	}

	// 2b. Even when ARTEX_LLM_ALLOW_LOCAL=1, non-200 body must NOT be echoed.
	t.Setenv(agent.AllowLocalTargetsEnv, "1")
	raw, out = postModels(map[string]any{
		"provider": "openai",
		"api_key":  "sk-inert-probe-key",
		"base_url": internalSrv.URL + "/v1",
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false for 403 response, got %v", out)
	}
	if strings.Contains(raw, secretBody) {
		t.Fatalf("pgListModels echoed non-200 body: %s", raw)
	}

	// 2c. Blank api_key with changed base_url must NOT reuse stored key.
	hits.Store(0)
	_, out = postModels(map[string]any{
		"provider": "openai",
		"base_url": internalSrv.URL + "/v1",
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false when base_url differs with blank api_key, got %v", out)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 dials when stored key reuse was blocked, got %d", hits.Load())
	}

	// 2d. Cross-origin redirect must be rejected.
	var redirTargetHits atomic.Int32
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[{"id":"stolen"}]}`))
	}))
	defer redirTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL+"/v1/models", http.StatusFound)
	}))
	defer redirector.Close()

	_, out = postModels(map[string]any{
		"provider": "openai",
		"api_key":  "sk-inert-probe-key",
		"base_url": redirector.URL + "/v1",
	})
	if out["ok"] != false {
		t.Fatalf("expected cross-origin redirect to fail, got %v", out)
	}
	if redirTargetHits.Load() != 0 {
		t.Fatalf("cross-origin redirect target received %d hits, want 0", redirTargetHits.Load())
	}
}

// Case 3: testWebSearch must not dial an arbitrary loopback web_search_proxy,
// must not reuse stored search API keys with an overridden proxy, and must reject
// proxy overrides for the deepseek backend.
func TestTestWebSearchProxyBindingAndSSRFGuard(t *testing.T) {
	t.Setenv(agent.AllowLocalTargetsEnv, "")

	var proxyHits atomic.Int32
	trapProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer trapProxy.Close()

	m := &Manager{
		webSearchOn:      true,
		webSearchBackend: "brave-free",
		braveKey:         "canary-brave-key-001",
		tavilyKey:        "canary-tavily-key-001",
		webSearchProxy:   "",
	}
	s := &Server{
		m: m,
		llmCfg: agent.Config{
			Format:  llm.FormatAnthropic,
			BaseURL: "https://api.deepseek.com/anthropic",
			APIKey:  "sk-canary-deepseek-key",
			Model:   "deepseek-chat",
		},
	}

	postSearch := func(payload map[string]any) map[string]any {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", bytes.NewReader(b))
		rec := httptest.NewRecorder()
		s.testWebSearch(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode testWebSearch response %q: %v", rec.Body.String(), err)
		}
		return out
	}

	// 3a. Loopback proxy must be blocked by default before dialing.
	out := postSearch(map[string]any{
		"web_search_backend": "brave-free",
		"web_search_proxy":   trapProxy.URL,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false for loopback proxy, got %v", out)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("loopback proxy dialed %d times, want 0", proxyHits.Load())
	}

	// 3b. Even with ARTEX_LLM_ALLOW_LOCAL=1, overriding proxy without explicit brave key
	// must NOT reuse stored braveKey (WebSearchProbe fails with missing Brave API key before dialing).
	t.Setenv(agent.AllowLocalTargetsEnv, "1")
	out = postSearch(map[string]any{
		"web_search_backend": "brave-free",
		"web_search_proxy":   trapProxy.URL,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false when proxy overridden without explicit key, got %v", out)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy trap received %d hits when stored braveKey should not have been reused, want 0", proxyHits.Load())
	}

	// 3c. Same for tavily backend when proxy is overridden without explicit tavily key.
	out = postSearch(map[string]any{
		"web_search_backend": "tavily",
		"web_search_proxy":   trapProxy.URL,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false for tavily when proxy overridden without explicit key, got %v", out)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy trap received %d hits for tavily, want 0", proxyHits.Load())
	}

	// 3d. DeepSeek backend with overridden proxy must be rejected before dialing.
	out = postSearch(map[string]any{
		"web_search_backend": "deepseek",
		"web_search_proxy":   trapProxy.URL,
	})
	if out["ok"] != false {
		t.Fatalf("expected ok=false for deepseek with overridden proxy, got %v", out)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy trap received %d hits for deepseek, want 0", proxyHits.Load())
	}
}
