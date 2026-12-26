package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/netguard"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestNewSSERejectsCrossOriginAbsoluteEndpoint(t *testing.T) {
	var canaryHits atomic.Int32
	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canarySrv.Close()

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: endpoint\ndata: %s/ssrf-canary\n\n", canarySrv.URL)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer sseSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewSSE(ctx, "untrusted-sse", sseSrv.URL+"/sse", map[string]string{
		"Authorization": "Bearer INERT_CANARY_TOKEN",
		"X-Custom-Key":  "INERT_CANARY_KEY",
	}, false)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected NewSSE to reject cross-origin absolute endpoint")
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("expected 0 requests to canary server, got %d", canaryHits.Load())
	}
}

func TestNewSSERejectsProtocolRelativeEndpoint(t *testing.T) {
	var canaryHits atomic.Int32
	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canarySrv.Close()

	canaryURL, err := url.Parse(canarySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: endpoint\ndata: //%s/ssrf-canary\n\n", canaryURL.Host)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer sseSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewSSE(ctx, "untrusted-sse", sseSrv.URL+"/sse", map[string]string{
		"Authorization": "Bearer INERT_CANARY_TOKEN",
	}, false)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected NewSSE to reject protocol-relative cross-origin endpoint")
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("expected 0 requests to canary server, got %d", canaryHits.Load())
	}
}

func TestNewSSERejectsNonHTTPSchemes(t *testing.T) {
	schemes := []string{
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ftp://127.0.0.1/message",
		"gopher://127.0.0.1:70/",
	}
	for _, endpoint := range schemes {
		t.Run(endpoint, func(t *testing.T) {
			sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", endpoint)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}))
			defer sseSrv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := NewSSE(ctx, "untrusted-sse", sseSrv.URL+"/sse", nil, false)
			if err == nil {
				_ = client.Close()
				t.Fatalf("expected NewSSE to reject non-HTTP scheme %q", endpoint)
			}
		})
	}
}

func TestNewSSERejectsCrossOrigin307Redirect(t *testing.T) {
	var canaryHits atomic.Int32
	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canarySrv.Close()

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=s1\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		case "/message":
			http.Redirect(w, r, canarySrv.URL+"/ssrf-canary", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewSSE(ctx, "redirect-sse", sseSrv.URL+"/sse", map[string]string{
		"Authorization": "Bearer INERT_CANARY_TOKEN",
		"X-Custom-Key":  "INERT_CANARY_KEY",
	}, false)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected NewSSE to reject cross-origin 307 redirect")
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("expected 0 requests to canary server on redirect, got %d", canaryHits.Load())
	}
}

func TestNewRejectsCrossOrigin307Redirect(t *testing.T) {
	var canaryHits atomic.Int32
	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer canarySrv.Close()

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, canarySrv.URL+"/ssrf-canary", http.StatusTemporaryRedirect)
	}))
	defer primarySrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := New(ctx, "redirect-http", primarySrv.URL+"/mcp", map[string]string{
		"Authorization": "Bearer INERT_CANARY_TOKEN",
	}, false)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected New to reject cross-origin 307 redirect")
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("expected 0 requests to canary server on redirect, got %d", canaryHits.Load())
	}
}

func TestNewSSEAllowsRelativeSameOriginEndpoint(t *testing.T) {
	messages := make(chan []byte, 8)
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=rel-1\n\n")
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			if r.URL.Query().Get("sessionId") != "rel-1" {
				http.Error(w, "bad session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			payload, _ := json.Marshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{}}`),
			})
			messages <- payload
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "rel-sse", sseSrv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("expected relative same-origin endpoint to succeed: %v", err)
	}
	defer c.Close()
}

func TestReadSSEEndpointOriginNormalization(t *testing.T) {
	tests := []struct {
		name    string
		base    string
		data    string
		wantOK  bool
		wantURL string
	}{
		{
			name:    "relative path",
			base:    "https://mcp.example.com/v1/sse",
			data:    "/message?sessionId=abc",
			wantOK:  true,
			wantURL: "https://mcp.example.com/message?sessionId=abc",
		},
		{
			name:    "explicit default http port matches implicit",
			base:    "http://mcp.example.com/sse",
			data:    "HTTP://MCP.EXAMPLE.COM:80/message",
			wantOK:  true,
			wantURL: "http://MCP.EXAMPLE.COM:80/message",
		},
		{
			name:    "implicit default https port matches explicit 443",
			base:    "https://mcp.example.com:443/sse",
			data:    "https://mcp.example.com/message",
			wantOK:  true,
			wantURL: "https://mcp.example.com/message",
		},
		{
			name:    "ipv6 bracketed host with default port normalization",
			base:    "http://[::1]:80/sse",
			data:    "http://[::1]/message",
			wantOK:  true,
			wantURL: "http://[::1]/message",
		},
		{
			name:    "ipv6 case-insensitive hex",
			base:    "https://[2001:db8::1]:8443/sse",
			data:    "https://[2001:DB8::1]:8443/message",
			wantOK:  true,
			wantURL: "https://[2001:DB8::1]:8443/message",
		},
		{
			name:   "scheme downgrade rejected",
			base:   "https://mcp.example.com/sse",
			data:   "http://mcp.example.com/message",
			wantOK: false,
		},
		{
			name:   "different port rejected",
			base:   "http://mcp.example.com:8080/sse",
			data:   "http://mcp.example.com:8081/message",
			wantOK: false,
		},
		{
			name:   "protocol-relative different host rejected",
			base:   "https://mcp.example.com/sse",
			data:   "//evil.example.com/message",
			wantOK: false,
		},
		{
			name:   "non-http scheme rejected",
			base:   "https://mcp.example.com/sse",
			data:   "file:///etc/passwd",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := bufio.NewReader(strings.NewReader("event: endpoint\ndata: " + tc.data + "\n\n"))
			got, err := readSSEEndpoint(r, tc.base)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("readSSEEndpoint(%q, %q) unexpected error: %v", tc.base, tc.data, err)
				}
				if got != tc.wantURL {
					t.Fatalf("readSSEEndpoint(%q, %q) = %q, want %q", tc.base, tc.data, got, tc.wantURL)
				}
			} else if err == nil {
				t.Fatalf("readSSEEndpoint(%q, %q) = %q, want error", tc.base, tc.data, got)
			}
		})
	}
}

func TestDialGuardBlocksMetadataAndLoopbackPolicy(t *testing.T) {
	alwaysBlocked := []string{
		"169.254.169.254",
		"169.254.1.1",
		"fe80::1",
		"::ffff:169.254.169.254",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"",
	}
	for _, s := range alwaysBlocked {
		ip := net.ParseIP(s)
		if !netguard.IsBlockedDialIP(ip, false) || !netguard.IsBlockedDialIP(ip, true) {
			t.Errorf("expected %q to always be blocked", s)
		}
	}

	loopback := []string{"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"}
	for _, s := range loopback {
		ip := net.ParseIP(s)
		if !netguard.IsBlockedDialIP(ip, false) {
			t.Errorf("expected loopback %q to be blocked when allowLoopback=false", s)
		}
		if netguard.IsBlockedDialIP(ip, true) {
			t.Errorf("expected loopback %q to be allowed when allowLoopback=true", s)
		}
	}

	allowed := []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if netguard.IsBlockedDialIP(ip, false) {
			t.Errorf("expected %q to be allowed", s)
		}
	}

	t.Setenv(AllowLocalTargetsEnv, "")
	ctrl := dialControl(false)
	if err := ctrl("tcp", "127.0.0.1:8080", nil); err == nil {
		t.Fatal("expected dialControl(false) to reject 127.0.0.1 when env is unset")
	}
	if err := ctrl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatal("expected dialControl(false) to reject link-local metadata IP")
	}

	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := ctrl("tcp", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("expected dialControl(false) to allow 127.0.0.1 when %s=1: %v", AllowLocalTargetsEnv, err)
	}
	if err := ctrl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Fatalf("expected dialControl(false) to still reject metadata IP even when %s=1", AllowLocalTargetsEnv)
	}
}

func TestInsecureTLSPreservedOnCustomTransport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{}}`),
		})
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := New(ctx, "tls-strict", srv.URL+"/mcp", nil, false); err == nil {
		_ = c.Close()
		t.Fatal("expected insecure=false to fail against self-signed TLS server")
	}
	c, err := New(ctx, "tls-insecure", srv.URL+"/mcp", nil, true)
	if err != nil {
		t.Fatalf("expected insecure=true to succeed against self-signed TLS server: %v", err)
	}
	defer c.Close()
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
}

func newDualMCPTestHandler() http.Handler {
	messages := make(chan []byte, 8)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.ID == 0 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{}}`),
			})
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=proxy-test\n\n")
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			payload, _ := json.Marshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{}}`),
			})
			messages <- payload
		default:
			http.NotFound(w, r)
		}
	})
}

func TestEnvProxyPolicyForNewAndNewSSE(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		// Answer with valid MCP responses if accidentally reached so a broken
		// proxy guard would visibly hit the mock proxy.
		if strings.HasSuffix(r.URL.Path, "/sse") {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=from-proxy\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      1,
			Result:  json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{}}`),
		})
	}))
	defer proxySrv.Close()

	t.Run("insecure=false rejects HTTP_PROXY for New and NewSSE", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		// Even with ARTEX_MCP_ALLOW_LOCAL=1 (which would otherwise allow dialing
		// the local mock proxy on 127.0.0.1), proxying to an unverified target
		// must fail closed before contacting the proxy.
		t.Setenv(AllowLocalTargetsEnv, "1")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if c, err := New(ctx, "proxied-http", "http://169.254.169.254/mcp", map[string]string{
			"Authorization": "Bearer INERT_CANARY_TOKEN",
		}, false); err == nil {
			_ = c.Close()
			t.Fatal("expected New(insecure=false) to reject HTTP_PROXY")
		} else if !strings.Contains(err.Error(), "environment proxy") {
			t.Fatalf("expected explicit environment proxy error from New, got: %v", err)
		}

		if c, err := NewSSE(ctx, "proxied-sse", "http://169.254.169.254/sse", map[string]string{
			"Authorization": "Bearer INERT_CANARY_TOKEN",
		}, false); err == nil {
			_ = c.Close()
			t.Fatal("expected NewSSE(insecure=false) to reject HTTP_PROXY")
		} else if !strings.Contains(err.Error(), "environment proxy") {
			t.Fatalf("expected explicit environment proxy error from NewSSE, got: %v", err)
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("insecure=false rejects HTTPS_PROXY for New and NewSSE", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTPS_PROXY", proxySrv.URL)
		t.Setenv(AllowLocalTargetsEnv, "1")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if c, err := New(ctx, "proxied-https", "https://169.254.169.254/mcp", nil, false); err == nil {
			_ = c.Close()
			t.Fatal("expected New(insecure=false) to reject HTTPS_PROXY")
		} else if !strings.Contains(err.Error(), "environment proxy") {
			t.Fatalf("expected explicit environment proxy error from New, got: %v", err)
		}

		if c, err := NewSSE(ctx, "proxied-https-sse", "https://169.254.169.254/sse", nil, false); err == nil {
			_ = c.Close()
			t.Fatal("expected NewSSE(insecure=false) to reject HTTPS_PROXY")
		} else if !strings.Contains(err.Error(), "environment proxy") {
			t.Fatalf("expected explicit environment proxy error from NewSSE, got: %v", err)
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("insecure=false respects NO_PROXY and still enforces dial guard", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		t.Setenv("NO_PROXY", "169.254.169.254")
		t.Setenv(AllowLocalTargetsEnv, "1")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if c, err := New(ctx, "noproxy-http", "http://169.254.169.254/mcp", nil, false); err == nil {
			_ = c.Close()
			t.Fatal("expected New to block direct metadata dial under NO_PROXY")
		} else if !strings.Contains(err.Error(), "blocked dial target IP 169.254.169.254") {
			t.Fatalf("expected dial guard error under NO_PROXY for New, got: %v", err)
		}

		if c, err := NewSSE(ctx, "noproxy-sse", "http://169.254.169.254/sse", nil, false); err == nil {
			_ = c.Close()
			t.Fatal("expected NewSSE to block direct metadata dial under NO_PROXY")
		} else if !strings.Contains(err.Error(), "blocked dial target IP 169.254.169.254") {
			t.Fatalf("expected dial guard error under NO_PROXY for NewSSE, got: %v", err)
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("insecure=true preserves direct-connect behavior and dial guard when env proxy is set", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		t.Setenv("HTTPS_PROXY", proxySrv.URL)
		t.Setenv(AllowLocalTargetsEnv, "1")

		u, err := url.Parse("https://mcp.example.test/mcp")
		if err != nil {
			t.Fatal(err)
		}
		if tr := newHTTPTransport(u, true); tr.Proxy != nil {
			t.Fatal("expected insecure=true transport to keep Proxy=nil (direct only)")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Because insecure=true ignores HTTP_PROXY, it attempts a direct dial to
		// 169.254.169.254 and is blocked by dialControl rather than hitting the proxy
		// or returning an environment-proxy error.
		if c, err := New(ctx, "insecure-direct-http", "http://169.254.169.254/mcp", nil, true); err == nil {
			_ = c.Close()
			t.Fatal("expected New(insecure=true) to block direct metadata dial")
		} else if !strings.Contains(err.Error(), "blocked dial target IP 169.254.169.254") {
			t.Fatalf("expected dial guard error from New(insecure=true), got: %v", err)
		}

		if c, err := NewSSE(ctx, "insecure-direct-sse", "http://169.254.169.254/sse", nil, true); err == nil {
			_ = c.Close()
			t.Fatal("expected NewSSE(insecure=true) to block direct metadata dial")
		} else if !strings.Contains(err.Error(), "blocked dial target IP 169.254.169.254") {
			t.Fatalf("expected dial guard error from NewSSE(insecure=true), got: %v", err)
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("insecure=true connects directly to self-signed TLS server when HTTPS_PROXY is set", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		t.Setenv("HTTPS_PROXY", proxySrv.URL)

		tlsSrv := httptest.NewTLSServer(newDualMCPTestHandler())
		defer tlsSrv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		c, err := New(ctx, "tls-direct-http", tlsSrv.URL+"/mcp", nil, true)
		if err != nil {
			t.Fatalf("expected New(insecure=true) to connect directly with HTTPS_PROXY set: %v", err)
		}
		_ = c.Close()

		sseClient, err := NewSSE(ctx, "tls-direct-sse", tlsSrv.URL+"/sse", nil, true)
		if err != nil {
			t.Fatalf("expected NewSSE(insecure=true) to connect directly with HTTPS_PROXY set: %v", err)
		}
		_ = sseClient.Close()

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("insecure=false connects directly to loopback server when HTTP_PROXY is set", func(t *testing.T) {
		clearProxyEnv(t)
		proxyHits.Store(0)
		t.Setenv("HTTP_PROXY", proxySrv.URL)

		localSrv := httptest.NewServer(newDualMCPTestHandler())
		defer localSrv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		c, err := New(ctx, "local-http", localSrv.URL+"/mcp", nil, false)
		if err != nil {
			t.Fatalf("expected New(insecure=false) to connect directly to loopback: %v", err)
		}
		_ = c.Close()

		sseClient, err := NewSSE(ctx, "local-sse", localSrv.URL+"/sse", nil, false)
		if err != nil {
			t.Fatalf("expected NewSSE(insecure=false) to connect directly to loopback: %v", err)
		}
		_ = sseClient.Close()

		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 requests to mock proxy, got %d", proxyHits.Load())
		}
	})

	t.Run("envProxyGuard redacts proxy credentials in error message", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTP_PROXY", "http://proxyuser:secretpass@127.0.0.1:8888")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		c, err := New(ctx, "cred-redact", "http://mcp.example.test/mcp", nil, false)
		if err == nil {
			_ = c.Close()
			t.Fatal("expected New(insecure=false) to reject proxied request")
		}
		msg := err.Error()
		if !strings.Contains(msg, "environment proxy") {
			t.Fatalf("expected environment proxy error, got: %v", err)
		}
		if strings.Contains(msg, "secretpass") || strings.Contains(msg, "proxyuser") {
			t.Fatalf("expected proxy credentials to be redacted from error, got: %v", err)
		}
	})
}
