package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestReplayTrafficHandler(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Replayed", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong:" + r.Header.Get("X-Custom")))
	}))
	defer target.Close()

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	srv := &Server{m: &Manager{traffic: tr}}
	targetURL, _ := url.Parse(target.URL)

	// 1) Empty body -> 400
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/replay", strings.NewReader(`{}`))
	srv.replayTraffic(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty replay status = %d, want 400", rec.Code)
	}

	// 2) Loopback target without allow_local -> 403
	raw := fmt.Sprintf("GET /ping HTTP/1.1\nHost: %s\nX-Custom: abc\n\n", targetURL.Host)
	bodyBlocked, _ := json.Marshal(traffic.ReplayRequest{
		RawRequest: raw,
		Scheme:     "http",
		AllowLocal: false,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/traffic/replay", bytes.NewReader(bodyBlocked))
	srv.replayTraffic(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked local replay status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 3) Loopback target with allow_local=true -> 200
	bodyAllowed, _ := json.Marshal(traffic.ReplayRequest{
		RawRequest: raw,
		Scheme:     "http",
		AllowLocal: true,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/traffic/replay", bytes.NewReader(bodyAllowed))
	srv.replayTraffic(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed replay status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var res traffic.ReplayResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal replay result: %v", err)
	}
	if res.Status != http.StatusOK || res.Body != "pong:abc" {
		t.Fatalf("unexpected replay result: %+v", res)
	}
}

func TestExportTrafficHARHandlerErrors(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	srv := &Server{m: &Manager{traffic: tr}}

	// Empty ids -> 400
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/export/har", strings.NewReader(`{"ids":[]}`))
	srv.exportTrafficHAR(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty ids status = %d, want 400", rec.Code)
	}

	// Unknown id -> 404
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/traffic/export/har", strings.NewReader(`{"ids":["missing-1"]}`))
	srv.exportTrafficHAR(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing id status = %d, want 404", rec.Code)
	}

	// Disabled traffic -> 404
	disabledSrv := &Server{m: &Manager{}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/traffic/export/har", strings.NewReader(`{"ids":["x-1"]}`))
	disabledSrv.exportTrafficHAR(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled traffic status = %d, want 404", rec.Code)
	}
}
