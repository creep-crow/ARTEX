package traffic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestExportHARStreamingAndSpilledBlobs(t *testing.T) {
	tr, _ := openTraffic(t)

	// 1) Text exchange with spilled request and response bodies, cookies, query string.
	bigReq := bytes.Repeat([]byte("req-chunk-"), 30*1024)   // ~300 KiB
	bigResp := bytes.Repeat([]byte("resp-chunk-"), 30*1024) // ~330 KiB
	f1 := newFlow("api.example.test", "POST", "/v1/items?page=2&tag=a%20b", bigReq, bigResp, withRespType("application/json"))
	f1.Request.Header.Set("Cookie", "sid=abc123; theme=dark")
	f1.Response.Header.Add("Set-Cookie", "sid=xyz789; Path=/; HttpOnly")
	tr.record(f1)

	// 2) Binary response body (PNG magic + NUL bytes) to verify base64 encoding.
	binBody := append([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02}, bytes.Repeat([]byte{0xff, 0x00}, 150*1024)...)
	f2 := newFlow("cdn.example.test", "GET", "/logo.png", nil, binBody, withRespType("image/png"))
	tr.record(f2)

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}

	ids, err := tr.ValidateExportIDs([]string{rows[0].ID, rows[1].ID, rows[0].ID})
	if err != nil {
		t.Fatalf("ValidateExportIDs() error = %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("deduplicated ids len = %d, want 2", len(ids))
	}

	var buf bytes.Buffer
	if err := tr.ExportHAR(context.Background(), ids, &buf); err != nil {
		t.Fatalf("ExportHAR() error = %v", err)
	}

	var har struct {
		Log struct {
			Version string `json:"version"`
			Creator struct {
				Name string `json:"name"`
			} `json:"creator"`
			Entries []struct {
				StartedDateTime string `json:"startedDateTime"`
				Request         struct {
					Method      string         `json:"method"`
					URL         string         `json:"url"`
					HTTPVersion string         `json:"httpVersion"`
					Cookies     []harNameValue `json:"cookies"`
					Headers     []harNameValue `json:"headers"`
					QueryString []harNameValue `json:"queryString"`
					PostData    *struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status   int            `json:"status"`
					Cookies  []harNameValue `json:"cookies"`
					Headers  []harNameValue `json:"headers"`
					Content  struct {
						Size     int64  `json:"size"`
						MimeType string `json:"mimeType"`
						Encoding string `json:"encoding"`
						Text     string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(buf.Bytes(), &har); err != nil {
		t.Fatalf("HAR is not valid JSON: %v", err)
	}
	if har.Log.Version != "1.2" || har.Log.Creator.Name != "ARTEX" {
		t.Fatalf("unexpected HAR header: %+v", har.Log)
	}
	if len(har.Log.Entries) != 2 {
		t.Fatalf("entries len = %d, want 2", len(har.Log.Entries))
	}

	var e1, e2 int = -1, -1
	for i, e := range har.Log.Entries {
		if strings.Contains(e.Request.URL, "/v1/items") {
			e1 = i
		}
		if strings.Contains(e.Request.URL, "/logo.png") {
			e2 = i
		}
	}
	if e1 < 0 || e2 < 0 {
		t.Fatalf("expected both entries in HAR, got e1=%d e2=%d", e1, e2)
	}

	entry1 := har.Log.Entries[e1]
	if entry1.Request.PostData == nil || entry1.Request.PostData.Text != string(bigReq) {
		t.Fatalf("entry1 postData mismatch: len=%d want=%d", len(entry1.Request.PostData.Text), len(bigReq))
	}
	if entry1.Response.Content.Text != string(bigResp) {
		t.Fatalf("entry1 response text mismatch: len=%d want=%d", len(entry1.Response.Content.Text), len(bigResp))
	}
	if len(entry1.Request.QueryString) != 2 || entry1.Request.QueryString[1].Value != "a b" {
		t.Fatalf("unexpected queryString: %+v", entry1.Request.QueryString)
	}
	if len(entry1.Request.Cookies) != 2 || entry1.Request.Cookies[0].Value != RedactedPlaceholder || entry1.Request.Cookies[1].Value != RedactedPlaceholder {
		t.Fatalf("expected redacted request cookies, got %+v", entry1.Request.Cookies)
	}
	if len(entry1.Response.Cookies) != 1 || entry1.Response.Cookies[0].Value != RedactedPlaceholder {
		t.Fatalf("expected redacted response cookies, got %+v", entry1.Response.Cookies)
	}
	if strings.Contains(buf.String(), "abc123") || strings.Contains(buf.String(), "xyz789") {
		t.Fatalf("exported HAR leaked raw cookie values")
	}

	entry2 := har.Log.Entries[e2]
	if entry2.Response.Content.Encoding != "base64" {
		t.Fatalf("entry2 encoding = %q, want base64", entry2.Response.Content.Encoding)
	}
	decoded, err := base64.StdEncoding.DecodeString(entry2.Response.Content.Text)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if !bytes.Equal(decoded, binBody) {
		t.Fatalf("binary blob mismatch: len=%d want=%d", len(decoded), len(binBody))
	}

	// Batch cap check.
	tooMany := make([]string, MaxHARExportBatch+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("id-%d", i)
	}
	if _, err := tr.ValidateExportIDs(tooMany); !errors.Is(err, ErrHARBatchTooLarge) {
		t.Fatalf("expected ErrHARBatchTooLarge, got %v", err)
	}
}

func TestExportHARDefaultRedactionSyntheticSecrets(t *testing.T) {
	tr, _ := openTraffic(t)

	// Synthetic secrets that must NEVER appear in exported HAR output.
	secrets := []string{
		"fake_bearer_token_9f8e7d6c5b4a",
		"ZmFrZV9wcm94eTpmYWtlX3Bhc3M=",
		"fake_api_key_xyz987654",
		"fake_req_session_cookie_111",
		"fake_csrf_cookie_222",
		"fake_resp_session_cookie_333",
		"fake_amz_sig_444",
		"fake_amz_cred_555",
		"fake_amz_sts_666",
		"fake_url_token_777",
		"fake_goog_sig_888",
		"fake_ref_access_token_999",
		"fake_json_password_aaa",
		"fake_client_secret_bbb",
		"fake_nested_sig_ccc",
		"fake_resp_access_token_ddd",
		"fake_resp_refresh_token_eee",
		"fake_jwt_sig_fff",
		"fake_form_password_ggg",
		"fake_form_apikey_hhh",
		"FAKE_PRIVATE_KEY_MATERIAL_III",
	}

	// Exchange 1: JSON request/response with Authorization, Cookie, Set-Cookie, signed URLs, and sensitive JSON fields.
	reqJSON := []byte(`{"username":"demo_user","password":"fake_json_password_aaa","nested":{"client_secret":"fake_client_secret_bbb","signed_url":"https://s3.example.test/a?X-Amz-Signature=fake_nested_sig_ccc&page=1"},"note":"keep_me"}`)
	respJSON := []byte(`{"status":"ok","access_token":"fake_resp_access_token_ddd","refresh_token":"fake_resp_refresh_token_eee","blob":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vX3VzZXIifQ.fake_jwt_sig_fff"}`)
	f1 := newFlow(
		"files.example.test",
		"POST",
		"/download?X-Amz-Signature=fake_amz_sig_444&X-Amz-Credential=fake_amz_cred_555&X-Amz-Security-Token=fake_amz_sts_666&token=fake_url_token_777&page=2",
		reqJSON,
		respJSON,
		withRespType("application/json"),
	)
	f1.Response.StatusCode = http.StatusFound
	f1.Request.Header.Set("Content-Type", "application/json")
	f1.Request.Header.Set("Authorization", "Bearer fake_bearer_token_9f8e7d6c5b4a")
	f1.Request.Header.Set("Proxy-Authorization", "Basic ZmFrZV9wcm94eTpmYWtlX3Bhc3M=")
	f1.Request.Header.Set("X-API-Key", "fake_api_key_xyz987654")
	f1.Request.Header.Set("Cookie", "sid=fake_req_session_cookie_111; csrf_token=fake_csrf_cookie_222")
	f1.Request.Header.Set("Referer", "https://app.example.test/cb?access_token=fake_ref_access_token_999&step=2")
	f1.Response.Header.Add("Set-Cookie", "sid=fake_resp_session_cookie_333; Path=/; HttpOnly; Secure")
	f1.Response.Header.Set("Location", "https://cdn.example.test/obj?X-Goog-Signature=fake_goog_sig_888&download=1")
	tr.record(f1)

	// Exchange 2: Form-urlencoded request + plain-text response with PEM key.
	reqForm := []byte("user=demo_user&password=fake_form_password_ggg&api_key=fake_form_apikey_hhh&remember=1")
	respText := []byte("ok\n-----BEGIN PRIVATE KEY-----\nFAKE_PRIVATE_KEY_MATERIAL_III\n-----END PRIVATE KEY-----\ndone")
	f2 := newFlow("auth.example.test", "POST", "/login", reqForm, respText, withRespType("text/plain"))
	f2.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tr.record(f2)

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}

	var buf bytes.Buffer
	if err := tr.ExportHAR(context.Background(), []string{rows[0].ID, rows[1].ID}, &buf); err != nil {
		t.Fatalf("ExportHAR() error = %v", err)
	}
	rawHAR := buf.String()

	// Verify valid JSON.
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("exported HAR is not valid JSON: %v", err)
	}

	// Verify NO synthetic secret leaked anywhere in the exported HAR file.
	for _, secret := range secrets {
		if strings.Contains(rawHAR, secret) {
			t.Errorf("exported HAR leaked synthetic secret %q", secret)
		}
	}

	// Verify structure and non-sensitive data are preserved alongside redaction placeholders.
	for _, want := range []string{
		"Bearer [REDACTED]",
		"Basic [REDACTED]",
		"sid=[REDACTED]; csrf_token=[REDACTED]",
		"sid=[REDACTED]; Path=/; HttpOnly; Secure",
		"X-Amz-Signature=[REDACTED]",
		"X-Goog-Signature=[REDACTED]",
		"page=2",
		"download=1",
		"demo_user",
		"keep_me",
		"remember=1",
	} {
		if !strings.Contains(rawHAR, want) {
			t.Errorf("expected redacted HAR to contain %q", want)
		}
	}
}
