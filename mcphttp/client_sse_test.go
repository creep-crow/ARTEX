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
		if !isBlockedDialIP(ip, false) || !isBlockedDialIP(ip, true) {
			t.Errorf("expected %q to always be blocked", s)
		}
	}

	loopback := []string{"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"}
	for _, s := range loopback {
		ip := net.ParseIP(s)
		if !isBlockedDialIP(ip, false) {
			t.Errorf("expected loopback %q to be blocked when allowLoopback=false", s)
		}
		if isBlockedDialIP(ip, true) {
			t.Errorf("expected loopback %q to be allowed when allowLoopback=true", s)
		}
	}

	allowed := []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if isBlockedDialIP(ip, false) {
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
