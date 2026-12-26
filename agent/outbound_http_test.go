package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/netguard"
)

func TestIsBlockedDialIP(t *testing.T) {
	cases := []struct {
		name          string
		ip            string
		allowLoopback bool
		wantBlocked   bool
	}{
		{"loopback v4 default blocked", "127.0.0.1", false, true},
		{"loopback v4 alt default blocked", "127.0.0.2", false, true},
		{"loopback v6 default blocked", "::1", false, true},
		{"loopback v4-mapped v6 default blocked", "::ffff:127.0.0.1", false, true},
		{"loopback v4 allowed with opt-in", "127.0.0.1", true, false},
		{"loopback v6 allowed with opt-in", "::1", true, false},
		{"loopback v4-mapped v6 allowed with opt-in", "::ffff:127.0.0.1", true, false},
		{"metadata 169.254.169.254 blocked", "169.254.169.254", false, true},
		{"metadata 169.254.169.254 blocked even with opt-in", "169.254.169.254", true, true},
		{"metadata v4-mapped v6 blocked even with opt-in", "::ffff:169.254.169.254", true, true},
		{"link-local v6 fe80::1 blocked even with opt-in", "fe80::1", true, true},
		{"unspecified v4 blocked even with opt-in", "0.0.0.0", true, true},
		{"unspecified v6 blocked even with opt-in", "::", true, true},
		{"multicast v4 blocked even with opt-in", "224.0.0.1", true, true},
		{"multicast v6 blocked even with opt-in", "ff02::1", true, true},
		{"rfc1918 10.x allowed", "10.0.0.5", false, false},
		{"rfc1918 172.16.x allowed", "172.16.1.2", false, false},
		{"rfc1918 192.168.x allowed", "192.168.1.10", false, false},
		{"public ip allowed", "93.184.216.34", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("failed to parse IP %q", tc.ip)
			}
			if got := netguard.IsBlockedDialIP(ip, tc.allowLoopback); got != tc.wantBlocked {
				t.Fatalf("netguard.IsBlockedDialIP(%s, %v) = %v, want %v", tc.ip, tc.allowLoopback, got, tc.wantBlocked)
			}
		})
	}
}

func TestOutboundDialControl(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	if err := outboundDialControl("tcp4", "127.0.0.1:8080", nil); err == nil {
		t.Fatal("expected 127.0.0.1 to be blocked by default")
	} else if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Fatalf("expected error to mention %s, got %v", AllowLocalTargetsEnv, err)
	}
	if err := outboundDialControl("tcp4", "169.254.169.254:80", nil); err == nil {
		t.Fatal("expected 169.254.169.254 to be blocked by default")
	}

	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := outboundDialControl("tcp4", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("expected 127.0.0.1 to be allowed when %s=1, got %v", AllowLocalTargetsEnv, err)
	}
	if err := outboundDialControl("tcp4", "169.254.169.254:80", nil); err == nil {
		t.Fatalf("expected 169.254.169.254 to remain blocked even when %s=1", AllowLocalTargetsEnv)
	}
	if err := outboundDialControl("tcp6", "[fe80::1%eth0]:80", nil); err == nil {
		t.Fatalf("expected fe80::1 to remain blocked even when %s=1", AllowLocalTargetsEnv)
	}
}

func TestQuotaAwareHTTPClientBlocksLoopbackAndRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default: loopback target must be blocked before dialing.
	t.Setenv(AllowLocalTargetsEnv, "")
	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected loopback request to fail by default")
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback server received %d requests, want 0", hits.Load())
	}

	// Default: loopback HTTP and SOCKS5 proxies must also be blocked before dialing.
	for _, proxyURL := range []string{srv.URL, "socks5://" + strings.TrimPrefix(srv.URL, "http://")} {
		pClient, err := quotaAwareHTTPClient(proxyURL, "")
		if err != nil {
			t.Fatalf("quotaAwareHTTPClient(%q): %v", proxyURL, err)
		}
		pReq, _ := http.NewRequest(http.MethodGet, "http://api.example.invalid/v1/models", nil)
		if _, err := pClient.Do(pReq); err == nil {
			t.Fatalf("expected loopback proxy %q to be blocked", proxyURL)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback proxy received %d requests, want 0", hits.Load())
	}

	// Invalid proxy schemes must be rejected.
	for _, bad := range []string{"ftp://proxy.example:21", "file:///etc/passwd", "proxy.example:8080", "http://"} {
		if _, err := quotaAwareHTTPClient(bad, ""); err == nil {
			t.Fatalf("expected invalid proxy %q to be rejected", bad)
		}
	}

	// Cross-origin redirects must be rejected even when loopback is allowed.
	t.Setenv(AllowLocalTargetsEnv, "1")
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if r.URL.Path == "/final" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, targetSrv.URL+"/stolen", http.StatusFound)
	}))
	defer redirector.Close()

	client, err = quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient: %v", err)
	}
	reqCross, _ := http.NewRequest(http.MethodGet, redirector.URL+"/cross", nil)
	if _, err := client.Do(reqCross); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("cross-origin redirect target received %d hits, want 0", targetHits.Load())
	}

	// Same-origin redirect should still succeed.
	reqSame, _ := http.NewRequest(http.MethodGet, redirector.URL+"/same", nil)
	resp, err := client.Do(reqSame)
	if err != nil {
		t.Fatalf("expected same-origin redirect to succeed, got %v", err)
	}
	_ = resp.Body.Close()
}

func TestValidateOutboundTarget(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := ValidateOutboundTarget(ctx, "http://127.0.0.1:8080", "http", "https", "socks5"); err == nil {
		t.Fatal("expected loopback proxy to be rejected by default")
	}
	if err := ValidateOutboundTarget(ctx, "http://169.254.169.254/latest/meta-data/", "http", "https"); err == nil {
		t.Fatal("expected metadata IP to be rejected")
	}
	if err := ValidateOutboundTarget(ctx, "ftp://10.0.0.1:21", "http", "https", "socks5"); err == nil {
		t.Fatal("expected ftp scheme to be rejected")
	}
	if err := ValidateOutboundTarget(ctx, "http://10.0.0.5:8080", "http", "https", "socks5"); err != nil {
		t.Fatalf("expected RFC1918 proxy to be allowed, got %v", err)
	}

	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := ValidateOutboundTarget(ctx, "http://127.0.0.1:8080", "http", "https", "socks5"); err != nil {
		t.Fatalf("expected loopback proxy to be allowed with %s=1, got %v", AllowLocalTargetsEnv, err)
	}
	if err := ValidateOutboundTarget(ctx, "http://169.254.169.254:80", "http", "https", "socks5"); err == nil {
		t.Fatalf("expected metadata IP to stay rejected even with %s=1", AllowLocalTargetsEnv)
	}
}
