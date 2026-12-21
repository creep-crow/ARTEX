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
