package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestProxyRewriteAPIAndLiveReload(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	// Start upstream echo server.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "auth=%s", r.Header.Get("Authorization"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	// Start live embedded MITM proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, dErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	m := &Manager{pg: pg, assets: pg.Assets(), traffic: tr, tasks: map[string]*Task{}}
	srv := &Server{m: m}

	// 1. Validation errors return 400 before persisting.
	badBodies := []string{
		`{"name":"no scope","scope_type":"exact_host","scope_pattern":"","section":"request_header","action":"set","match_key":"Authorization","replace_value":"Bearer x"}`,
		`{"name":"bad regex","scope_type":"url_regex","scope_pattern":"[invalid(","section":"request_header","action":"set","match_key":"Authorization","replace_value":"Bearer x"}`,
	}
	for _, body := range badBodies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", strings.NewReader(body))
		srv.trafficCreateRewriteRule(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// 2. Create valid global rule via API -> automatically reloads running proxy.
	createPayload, _ := json.Marshal(map[string]any{
		"name":          "API Auth",
		"priority":      10,
		"enabled":       true,
		"scope_type":    "exact_host",
		"scope_pattern": upstreamURL.Host,
		"section":       "request_header",
		"action":        "set",
		"match_key":     "Authorization",
		"match_mode":    "string",
		"replace_value": "Bearer live-v1",
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules", bytes.NewReader(createPayload))
	srv.trafficCreateRewriteRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create rule status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created db.ProxyRewriteRule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteGlobalProxyRewriteRule(created.ID)
		_ = m.ReloadProxyRewriteRules()
	})

	// Check settingsPayload reports active_rewrite_rules >= 1.
	settings := srv.settingsPayload()
	if activeCount, _ := settings["active_rewrite_rules"].(int); activeCount < 1 {
		t.Fatalf("settingsPayload active_rewrite_rules = %v, want >= 1", settings["active_rewrite_rules"])
	}

	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// Request through proxy immediately receives the injected header.
	resp, err := client.Get(upstream.URL + "/check")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(gotBody) != "auth=Bearer live-v1" {
		t.Fatalf("proxied response = %q, want %q", string(gotBody), "auth=Bearer live-v1")
	}

	// 3. Toggle rule off via API -> stops rewriting immediately without restart.
	toggleRec := httptest.NewRecorder()
	toggleReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/traffic/rewrite-rules/%d/toggle", created.ID), strings.NewReader(`{"enabled":false}`))
	toggleReq.SetPathValue("id", fmt.Sprintf("%d", created.ID))
	srv.trafficToggleRewriteRule(toggleRec, toggleReq)
	if toggleRec.Code != http.StatusOK {
		t.Fatalf("toggle status = %d, body = %s", toggleRec.Code, toggleRec.Body.String())
	}

	resp2, err := client.Get(upstream.URL + "/check")
	if err != nil {
		t.Fatalf("client.Get after toggle: %v", err)
	}
	gotBody2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(gotBody2) != "auth=" {
		t.Fatalf("after toggle off, proxied response = %q, want %q", string(gotBody2), "auth=")
	}
}
