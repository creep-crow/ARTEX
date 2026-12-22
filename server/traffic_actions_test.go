package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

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

func TestExportTrafficHARHandlerRedactsByDefault(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	const exID = "ex-synthetic-1"
	reqHead := strings.Join([]string{
		"POST /export?X-Amz-Signature=fake_http_sig_secret&page=1 HTTP/1.1",
		"Host: api.example.test",
		"Content-Type: application/json",
		"Authorization: Bearer fake_http_bearer_secret",
		"Cookie: session_id=fake_http_req_cookie_secret",
	}, "\n")
	reqBody := []byte(`{"password":"fake_http_req_password_secret","user":"alice"}`)
	respHead := strings.Join([]string{
		"HTTP/1.1 200 OK",
		"Content-Type: application/json",
		"Set-Cookie: session_id=fake_http_set_cookie_secret; Path=/; HttpOnly",
	}, "\n")
	respBody := []byte(`{"ok":true,"access_token":"fake_http_resp_token_secret"}`)

	_, err = tr.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		exID, time.Now().Unix(), "api.example.test", "POST", "/export",
		"https://api.example.test/export?X-Amz-Signature=fake_http_sig_secret&page=1",
		200, "application/json", len(reqBody), len(respBody), "",
	)
	if err != nil {
		t.Fatalf("insert exchange: %v", err)
	}
	_, err = tr.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		exID, reqHead, reqBody, respHead, respBody,
	)
	if err != nil {
		t.Fatalf("insert exchange_bodies: %v", err)
	}

	srv := &Server{m: &Manager{traffic: tr}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/export/har", strings.NewReader(`{"ids":["`+exID+`"]}`))
	srv.exportTrafficHAR(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".har") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	rawHAR := rec.Body.String()
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid HAR JSON: %v", err)
	}
	for _, secret := range []string{
		"fake_http_bearer_secret",
		"fake_http_req_cookie_secret",
		"fake_http_set_cookie_secret",
		"fake_http_sig_secret",
		"fake_http_req_password_secret",
		"fake_http_resp_token_secret",
	} {
		if strings.Contains(rawHAR, secret) {
			t.Errorf("HTTP HAR export leaked synthetic secret %q", secret)
		}
	}
	for _, want := range []string{
		"Bearer [REDACTED]",
		"session_id=[REDACTED]",
		"X-Amz-Signature=[REDACTED]",
		"alice",
	} {
		if !strings.Contains(rawHAR, want) {
			t.Errorf("expected redacted HAR to contain %q", want)
		}
	}

	// Also verify binary request/response containing synthetic PII are omitted
	// with explicit comments and neither plaintext nor base64 bytes leak.
	const binID = "ex-synthetic-bin-1"
	binReq := []byte("%PDF-1.7\n\x00Holder=ZhaoLiu_Synthetic_5501;ID=110105198808085555\n%%EOF")
	binResp := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00}
	binResp = append(binResp, []byte("Phone=13900139555;Email=zhaoliu.fake@example.invalid")...)
	_, err = tr.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		binID, time.Now().Unix(), "files.example.test", "POST", "/upload",
		"https://files.example.test/upload",
		200, "image/png", len(binReq), len(binResp), "",
	)
	if err != nil {
		t.Fatalf("insert binary exchange: %v", err)
	}
	_, err = tr.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		binID,
		"POST /upload HTTP/1.1\nHost: files.example.test\nContent-Type: application/pdf",
		binReq,
		"HTTP/1.1 200 OK\nContent-Type: image/png",
		binResp,
	)
	if err != nil {
		t.Fatalf("insert binary exchange_bodies: %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/traffic/export/har", strings.NewReader(`{"ids":["`+binID+`"]}`))
	srv.exportTrafficHAR(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("binary export status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	binHAR := rec.Body.String()
	for _, pii := range []string{
		"ZhaoLiu_Synthetic_5501",
		"110105198808085555",
		"13900139555",
		"zhaoliu.fake@example.invalid",
	} {
		if strings.Contains(binHAR, pii) {
			t.Errorf("HTTP HAR export leaked synthetic binary PII %q", pii)
		}
	}
	if strings.Contains(binHAR, `"encoding":"base64"`) {
		t.Errorf("HTTP HAR export unexpectedly emitted base64 encoding for binary body")
	}
	if !strings.Contains(binHAR, traffic.BinaryOmitReason) {
		t.Errorf("HTTP HAR export missing binary omission reason %q", traffic.BinaryOmitReason)
	}
}

func TestGetTrafficAndHostsResponseSchema(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	rows := []struct {
		id          string
		ts          int64
		host        string
		contentType string
	}{
		{"ex-1", 100, "api.example.test", "application/json"},
		{"ex-2", 200, "cdn.example.test", "image/png"},
	}
	for _, r := range rows {
		if _, err := tr.DB().Exec(
			`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,'GET','/','https://x/',200,?,0,10,'')`,
			r.id, r.ts, r.host, r.contentType,
		); err != nil {
			t.Fatalf("insert %s: %v", r.id, err)
		}
	}

	srv := &Server{m: &Manager{traffic: tr}}

	// Unfiltered poll: count and total both equal 2 without a redundant tr.Count().
	rec := httptest.NewRecorder()
	srv.getTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/traffic?page=0&size=50", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unfiltered /api/traffic status = %d", rec.Code)
	}
	var unfiltered struct {
		Count     int   `json:"count"`
		Total     int   `json:"total"`
		Page      int   `json:"page"`
		Size      int   `json:"size"`
		Exchanges []any `json:"exchanges"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unfiltered); err != nil {
		t.Fatalf("decode unfiltered response: %v", err)
	}
	if unfiltered.Count != 2 || unfiltered.Total != 2 || len(unfiltered.Exchanges) != 2 {
		t.Fatalf("unfiltered got count=%d total=%d len=%d, want 2/2/2", unfiltered.Count, unfiltered.Total, len(unfiltered.Exchanges))
	}

	// Filtered poll (hide_static=1): count stays global (2) while total reflects filter (1).
	rec = httptest.NewRecorder()
	srv.getTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/traffic?page=0&size=50&hide_static=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered /api/traffic status = %d", rec.Code)
	}
	var filtered struct {
		Count     int   `json:"count"`
		Total     int   `json:"total"`
		Exchanges []any `json:"exchanges"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
		t.Fatalf("decode filtered response: %v", err)
	}
	if filtered.Count != 2 || filtered.Total != 1 || len(filtered.Exchanges) != 1 {
		t.Fatalf("filtered got count=%d total=%d len=%d, want 2/1/1", filtered.Count, filtered.Total, len(filtered.Exchanges))
	}

	// /api/traffic/hosts preserves exact response schema and ordering.
	rec = httptest.NewRecorder()
	srv.getTrafficHosts(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/hosts", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/traffic/hosts status = %d", rec.Code)
	}
	var hostsResp struct {
		Hosts []traffic.HostCount `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hostsResp); err != nil {
		t.Fatalf("decode hosts response: %v", err)
	}
	if len(hostsResp.Hosts) != 2 || hostsResp.Hosts[0].Host != "cdn.example.test" || hostsResp.Hosts[1].Host != "api.example.test" {
		t.Fatalf("unexpected hosts response: %+v", hostsResp.Hosts)
	}
}
