package traffic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestExportHARStreamingAndSpilledBlobs(t *testing.T) {
	tr, _ := openTraffic(t)

	// 1) Text exchange with spilled request and response bodies, cookies, query string.
	bigReq := bytes.Repeat([]byte("req-chunk-"), 30*1024)   // ~300 KiB
	bigResp := bytes.Repeat([]byte("resp-chunk-"), 30*1024) // ~330 KiB
	f1 := newFlow("api.example.test", "POST", "/v1/items?page=2&tag=a%20b", bigReq, bigResp, withRespType("text/plain"))
	f1.Request.Header.Set("Content-Type", "text/plain")
	f1.Request.Header.Set("Cookie", "sid=abc123; theme=dark")
	f1.Response.Header.Add("Set-Cookie", "sid=xyz789; Path=/; HttpOnly")
	tr.record(f1)

	// 2) Binary response body (PNG magic + NUL bytes) must be omitted from default redacted HAR.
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
			Comment string `json:"comment"`
			Creator struct {
				Name string `json:"name"`
			} `json:"creator"`
			Entries []struct {
				StartedDateTime string `json:"startedDateTime"`
				Comment         string `json:"comment"`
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
						Comment  string `json:"comment"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int            `json:"status"`
					Cookies []harNameValue `json:"cookies"`
					Headers []harNameValue `json:"headers"`
					Content struct {
						Size     int64  `json:"size"`
						MimeType string `json:"mimeType"`
						Encoding string `json:"encoding"`
						Text     string `json:"text"`
						Comment  string `json:"comment"`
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
	if entry2.Response.Content.Encoding != "" || entry2.Response.Content.Text != "" {
		t.Fatalf("entry2 binary body should be omitted, got encoding=%q textLen=%d", entry2.Response.Content.Encoding, len(entry2.Response.Content.Text))
	}
	if entry2.Response.Content.Size != int64(len(binBody)) {
		t.Fatalf("entry2 content.size = %d, want %d", entry2.Response.Content.Size, len(binBody))
	}
	if !strings.Contains(entry2.Response.Content.Comment, BinaryOmitReason) {
		t.Fatalf("entry2 content.comment = %q, want %q", entry2.Response.Content.Comment, BinaryOmitReason)
	}
	if !strings.Contains(entry2.Comment, BinaryOmitReason) {
		t.Fatalf("entry2 entry.comment = %q, want %q", entry2.Comment, BinaryOmitReason)
	}
	if !strings.Contains(har.Log.Comment, "omitted 1 body(ies)") || !strings.Contains(har.Log.Comment, "binary") {
		t.Fatalf("log.comment = %q, want binary omission summary", har.Log.Comment)
	}
	binHeadB64 := base64.StdEncoding.EncodeToString(binBody[:24])
	if strings.Contains(buf.String(), binHeadB64) {
		t.Fatalf("exported HAR leaked base64 bytes of binary response")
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

// chunkedTestReader forces small/fixed Read sizes to exercise cross-boundary
// stream handling without relying on a single Read returning the whole payload.
type chunkedTestReader struct {
	r         io.Reader
	chunkSize int
}

func (c *chunkedTestReader) Read(p []byte) (int, error) {
	if len(p) > c.chunkSize {
		p = p[:c.chunkSize]
	}
	return c.r.Read(p)
}

// buildSyntheticLongSecret constructs a deterministic synthetic secret of at
// least targetLen bytes made of unique indexed segments, returning the full
// secret and representative fragments (start, quarter, middle, three-quarter,
// end) to verify neither the full secret nor any fragment leaks.
func buildSyntheticLongSecret(tag string, targetLen int) (string, []string) {
	var b strings.Builder
	var segs []string
	for i := 0; b.Len() < targetLen; i++ {
		seg := fmt.Sprintf("FAKE_%s_SEG_%05d_", tag, i)
		b.WriteString(seg)
		segs = append(segs, seg)
	}
	full := b.String()
	fragments := []string{
		full,
		segs[0],
		segs[len(segs)/4],
		segs[len(segs)/2],
		segs[(3*len(segs))/4],
		segs[len(segs)-1],
	}
	return full, fragments
}

func assertNoSecretFragments(t *testing.T, output string, label string, fragments []string) {
	t.Helper()
	for i, frag := range fragments {
		if strings.Contains(output, frag) {
			preview := frag
			if len(preview) > 48 {
				preview = preview[:48] + "..."
			}
			t.Errorf("%s leaked synthetic secret fragment #%d (%q)", label, i, preview)
		}
	}
}

func TestRedactStreamCrossBoundaryAndOversizedFields(t *testing.T) {
	// 1) Cross-chunk oversized sensitive JSON & plain-text fields within limit.
	longJSONSecret, jsonFrags := buildSyntheticLongSecret("JSONTOK", 100*1024)
	longBearerSecret, bearerFrags := buildSyntheticLongSecret("BEARER", 100*1024)
	longPEMSecret, pemFrags := buildSyntheticLongSecret("PEMKEY", 100*1024)

	jsonPayload := fmt.Sprintf(`{"safe":"keep_json_ok","pad":"%s","access_token":"%s"}`, strings.Repeat("a", 65000), longJSONSecret)
	for _, chunkSize := range []int{257, 64 * 1024} {
		res, err := RedactStream(&chunkedTestReader{r: strings.NewReader(jsonPayload), chunkSize: chunkSize}, "application/json")
		if err != nil {
			t.Fatalf("RedactStream(json, chunk=%d) error = %v", chunkSize, err)
		}
		if res.Omitted {
			t.Fatalf("RedactStream(json, chunk=%d) unexpectedly omitted valid JSON: %s", chunkSize, res.OmitReason)
		}
		outBytes, err := io.ReadAll(res.Reader)
		if err != nil {
			t.Fatalf("ReadAll(json, chunk=%d) error = %v", chunkSize, err)
		}
		out := string(outBytes)
		assertNoSecretFragments(t, out, fmt.Sprintf("json(chunk=%d)", chunkSize), jsonFrags)
		if !strings.Contains(out, `"access_token":"[REDACTED]"`) || !strings.Contains(out, `"safe":"keep_json_ok"`) {
			t.Errorf("json(chunk=%d) did not preserve structure/redaction marker", chunkSize)
		}
	}

	plainPayload := strings.Repeat("p", 65000) +
		"\nAuthorization: Bearer " + longBearerSecret +
		"\n-----BEGIN PRIVATE KEY-----\n" + longPEMSecret + "\n-----END PRIVATE KEY-----\nkeep_plain_ok"
	res, err := RedactStream(&chunkedTestReader{r: strings.NewReader(plainPayload), chunkSize: 64 * 1024}, "text/plain")
	if err != nil {
		t.Fatalf("RedactStream(plain) error = %v", err)
	}
	if res.Omitted {
		t.Fatalf("RedactStream(plain) unexpectedly omitted valid plain text: %s", res.OmitReason)
	}
	plainOutBytes, err := io.ReadAll(res.Reader)
	if err != nil {
		t.Fatalf("ReadAll(plain) error = %v", err)
	}
	plainOut := string(plainOutBytes)
	assertNoSecretFragments(t, plainOut, "plain(Bearer)", bearerFrags)
	assertNoSecretFragments(t, plainOut, "plain(PEM)", pemFrags)
	if !strings.Contains(plainOut, "Bearer [REDACTED]") || !strings.Contains(plainOut, "keep_plain_ok") {
		t.Errorf("plain output missing expected redaction placeholder or safe marker")
	}

	// 2) Oversized body exceeding MaxRedactBodyBytes must be omitted completely.
	oversizedSecret, _ := buildSyntheticLongSecret("OVERLIMIT", 100*1024)
	oversized := strings.Repeat("x", int(MaxRedactBodyBytes)-50*1024) + "password=" + oversizedSecret + strings.Repeat("y", 100*1024)
	overRes, err := RedactStream(&chunkedTestReader{r: strings.NewReader(oversized), chunkSize: 64 * 1024}, "text/plain")
	if err != nil {
		t.Fatalf("RedactStream(oversized) error = %v", err)
	}
	if !overRes.Omitted || overRes.OmitReason == "" || overRes.Reader != nil {
		t.Fatalf("expected oversized body to be omitted with reason and nil reader, got %+v", overRes)
	}

	// 3) Malformed/truncated JSON and multipart bodies must be omitted completely.
	truncJSON := `{"user":"alice","password":"FAKE_TRUNC_JSON_SECRET_VALUE`
	truncJSONRes, err := RedactStream(strings.NewReader(truncJSON), "application/json")
	if err != nil {
		t.Fatalf("RedactStream(truncJSON) error = %v", err)
	}
	if !truncJSONRes.Omitted || truncJSONRes.OmitReason == "" {
		t.Fatalf("expected truncated JSON body to be omitted, got %+v", truncJSONRes)
	}

	truncMultipart := "--bound123\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nFAKE_TRUNC_MP_SECRET_VALUE"
	truncMPRes, err := RedactStream(strings.NewReader(truncMultipart), "multipart/form-data; boundary=bound123")
	if err != nil {
		t.Fatalf("RedactStream(truncMultipart) error = %v", err)
	}
	if !truncMPRes.Omitted || truncMPRes.OmitReason == "" {
		t.Fatalf("expected truncated multipart body to be omitted, got %+v", truncMPRes)
	}

	missingBoundRes, err := RedactStream(strings.NewReader(truncMultipart), "multipart/form-data")
	if err != nil {
		t.Fatalf("RedactStream(missingBound) error = %v", err)
	}
	if !missingBoundRes.Omitted || missingBoundRes.OmitReason == "" {
		t.Fatalf("expected multipart body without boundary to be omitted, got %+v", missingBoundRes)
	}
}

func TestExportHARCrossChunkOversizedAndUnparseableBodies(t *testing.T) {
	tr, _ := openTraffic(t)

	// Exchange 1: Spilled blobs within MaxRedactBodyBytes containing >64 KiB
	// synthetic secrets that straddle 64 KiB read boundaries.
	reqLongSecret, reqLongFrags := buildSyntheticLongSecret("EX1_JSON_SECRET", 100*1024)
	respLongBearer, respBearerFrags := buildSyntheticLongSecret("EX1_BEARER_TOK", 100*1024)
	respLongPEM, respPEMFrags := buildSyntheticLongSecret("EX1_PEM_KEY", 100*1024)

	ex1Req := []byte(fmt.Sprintf(`{"user":"alice_safe","pad":"%s","client_secret":"%s"}`, strings.Repeat("p", 64*1024), reqLongSecret))
	ex1Resp := []byte(strings.Repeat("q", 64*1024) +
		"\nBearer " + respLongBearer +
		"\n-----BEGIN RSA PRIVATE KEY-----\n" + respLongPEM + "\n-----END RSA PRIVATE KEY-----\nkeep_ex1_ok")
	f1 := newFlow("api.example.test", "POST", "/v1/cross-chunk", ex1Req, ex1Resp, withRespType("text/plain"))
	f1.Request.Header.Set("Content-Type", "application/json")
	tr.record(f1)

	// Exchange 2: Oversized (> MaxRedactBodyBytes) spilled request and response
	// bodies with synthetic secrets spanning both 64 KiB and 4 MiB boundaries.
	ex2ReqSecret64K, ex2ReqFrags64K := buildSyntheticLongSecret("EX2_REQ_64K", 100*1024)
	ex2ReqSecret4M, ex2ReqFrags4M := buildSyntheticLongSecret("EX2_REQ_4M", 100*1024)
	ex2RespSecret4M, ex2RespFrags4M := buildSyntheticLongSecret("EX2_RESP_4M", 100*1024)

	ex2Req := make([]byte, 0, int(MaxRedactBodyBytes)+256*1024)
	ex2Req = append(ex2Req, bytes.Repeat([]byte("a"), 60*1024)...)
	ex2Req = append(ex2Req, []byte("token="+ex2ReqSecret64K+"&")...)
	padTo4M := int(MaxRedactBodyBytes) - len(ex2Req) - 20*1024
	if padTo4M > 0 {
		ex2Req = append(ex2Req, bytes.Repeat([]byte("b"), padTo4M)...)
	}
	ex2Req = append(ex2Req, []byte("password="+ex2ReqSecret4M+"&tail=1")...)

	ex2Resp := make([]byte, 0, int(MaxRedactBodyBytes)+256*1024)
	ex2Resp = append(ex2Resp, []byte(`{"pad":"`)...)
	ex2Resp = append(ex2Resp, bytes.Repeat([]byte("c"), int(MaxRedactBodyBytes)-40*1024)...)
	ex2Resp = append(ex2Resp, []byte(`","access_token":"`+ex2RespSecret4M+`"}`)...)

	f2 := newFlow("api.example.test", "POST", "/v1/oversized", ex2Req, ex2Resp, withRespType("application/json"))
	f2.Request.Header.Set("Content-Type", "text/plain")
	tr.record(f2)

	// Exchange 3: Unparseable/truncated JSON request and truncated multipart response.
	ex3JSONSecret, ex3JSONFrags := buildSyntheticLongSecret("EX3_TRUNC_JSON", 4096)
	ex3MPSecret, ex3MPFrags := buildSyntheticLongSecret("EX3_TRUNC_MP", 4096)
	ex3Req := []byte(`{"user":"bob","password":"` + ex3JSONSecret)
	ex3Resp := []byte("--testbound\r\nContent-Disposition: form-data; name=\"api_key\"\r\n\r\n" + ex3MPSecret)

	f3 := newFlow("api.example.test", "POST", "/v1/malformed", ex3Req, ex3Resp, withRespType("multipart/form-data; boundary=testbound"))
	f3.Request.Header.Set("Content-Type", "application/json")
	tr.record(f3)

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}

	var buf bytes.Buffer
	if err := tr.ExportHAR(context.Background(), []string{rows[0].ID, rows[1].ID, rows[2].ID}, &buf); err != nil {
		t.Fatalf("ExportHAR() error = %v", err)
	}
	rawHAR := buf.String()

	// Verify NO synthetic secret OR fragment leaked anywhere in the final HAR artifact.
	assertNoSecretFragments(t, rawHAR, "HAR(ex1 req JSON)", reqLongFrags)
	assertNoSecretFragments(t, rawHAR, "HAR(ex1 resp Bearer)", respBearerFrags)
	assertNoSecretFragments(t, rawHAR, "HAR(ex1 resp PEM)", respPEMFrags)
	assertNoSecretFragments(t, rawHAR, "HAR(ex2 req 64K)", ex2ReqFrags64K)
	assertNoSecretFragments(t, rawHAR, "HAR(ex2 req 4M)", ex2ReqFrags4M)
	assertNoSecretFragments(t, rawHAR, "HAR(ex2 resp 4M)", ex2RespFrags4M)
	assertNoSecretFragments(t, rawHAR, "HAR(ex3 trunc JSON)", ex3JSONFrags)
	assertNoSecretFragments(t, rawHAR, "HAR(ex3 trunc multipart)", ex3MPFrags)

	var har struct {
		Log struct {
			Comment string `json:"comment"`
			Entries []struct {
				Comment string `json:"comment"`
				Request struct {
					URL      string `json:"url"`
					PostData *struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
						Comment  string `json:"comment"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Content struct {
						Size     int64  `json:"size"`
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
						Comment  string `json:"comment"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(buf.Bytes(), &har); err != nil {
		t.Fatalf("exported HAR is not valid JSON: %v", err)
	}
	if len(har.Log.Entries) != 3 {
		t.Fatalf("entries len = %d, want 3", len(har.Log.Entries))
	}
	if !strings.Contains(har.Log.Comment, "omitted 4 body(ies)") {
		t.Errorf("expected top-level log.comment to note 4 omitted bodies, got %q", har.Log.Comment)
	}

	byPath := make(map[string]int, 3)
	for i, e := range har.Log.Entries {
		switch {
		case strings.Contains(e.Request.URL, "/v1/cross-chunk"):
			byPath["cross-chunk"] = i
		case strings.Contains(e.Request.URL, "/v1/oversized"):
			byPath["oversized"] = i
		case strings.Contains(e.Request.URL, "/v1/malformed"):
			byPath["malformed"] = i
		}
	}
	if len(byPath) != 3 {
		t.Fatalf("missing expected HAR entries: %+v", byPath)
	}

	// Exchange 1: redacted cleanly, not omitted.
	e1 := har.Log.Entries[byPath["cross-chunk"]]
	if e1.Comment != "" {
		t.Errorf("ex1 unexpected entry comment: %q", e1.Comment)
	}
	if e1.Request.PostData == nil || !strings.Contains(e1.Request.PostData.Text, `"client_secret":"[REDACTED]"`) || !strings.Contains(e1.Request.PostData.Text, `"user":"alice_safe"`) {
		t.Errorf("ex1 request postData not properly redacted")
	}
	if !strings.Contains(e1.Response.Content.Text, "Bearer [REDACTED]") || !strings.Contains(e1.Response.Content.Text, "keep_ex1_ok") {
		t.Errorf("ex1 response content not properly redacted")
	}

	// Exchange 2: oversized request and response bodies omitted and noted.
	e2 := har.Log.Entries[byPath["oversized"]]
	if e2.Request.PostData == nil || e2.Request.PostData.Text != "" || !strings.Contains(e2.Request.PostData.Comment, "omitted") {
		t.Errorf("ex2 request body should be omitted with comment, got %+v", e2.Request.PostData)
	}
	if e2.Response.Content.Text != "" || !strings.Contains(e2.Response.Content.Comment, "omitted") {
		t.Errorf("ex2 response body should be omitted with comment, got %+v", e2.Response.Content)
	}
	if !strings.Contains(e2.Comment, "request") || !strings.Contains(e2.Comment, "response") {
		t.Errorf("ex2 entry.comment should note omitted request and response bodies, got %q", e2.Comment)
	}

	// Exchange 3: malformed JSON and truncated multipart bodies omitted and noted.
	e3 := har.Log.Entries[byPath["malformed"]]
	if e3.Request.PostData == nil || e3.Request.PostData.Text != "" || !strings.Contains(e3.Request.PostData.Comment, "JSON") {
		t.Errorf("ex3 malformed JSON request should be omitted with JSON comment, got %+v", e3.Request.PostData)
	}
	if e3.Response.Content.Text != "" || !strings.Contains(e3.Response.Content.Comment, "multipart") {
		t.Errorf("ex3 truncated multipart response should be omitted with multipart comment, got %+v", e3.Response.Content)
	}
	if !strings.Contains(e3.Comment, "JSON") || !strings.Contains(e3.Comment, "multipart") {
		t.Errorf("ex3 entry.comment should note JSON and multipart omissions, got %q", e3.Comment)
	}
}

func TestExportHAROmitsBinaryBodiesWithSyntheticPII(t *testing.T) {
	tr, _ := openTraffic(t)

	// Synthetic personal information embedded inside binary payloads that must
	// NEVER appear in the exported HAR file (neither raw nor base64-encoded).
	syntheticPII := []string{
		"ZhangSan_Synthetic_9901",
		"11010119900101999X",
		"13800138999",
		"zhangsan.fake.pii@example.invalid",
		"No.88 FakePrivacyRoad Apt 402",
		"6222021001123456789",
		"LiSi_Synthetic_8802",
		"310101199202028888",
		"lisi.passport.E98765432",
		"WangWu_Multipart_7703",
		"440301199503037777",
	}

	// 1) Binary request upload (application/pdf) + binary response download (image/png, spilled blob).
	reqPDF := []byte("%PDF-1.7\n\x00\x01\x02Name: ZhangSan_Synthetic_9901\nID: 11010119900101999X\nPhone: 13800138999\nEmail: zhangsan.fake.pii@example.invalid\nAddress: No.88 FakePrivacyRoad Apt 402\n%%EOF")
	respPNG := append(
		[]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00},
		[]byte("tEXtProfile\x00Card:6222021001123456789;Holder:ZhangSan_Synthetic_9901")...,
	)
	respPNG = append(respPNG, bytes.Repeat([]byte{0x00, 0xfe, 0xed}, 60*1024)...) // spilled binary blob
	f1 := newFlow("files.example.test", "POST", "/v1/upload-id", reqPDF, respPNG, withRespType("image/png"))
	f1.Request.Header.Set("Content-Type", "application/pdf")
	tr.record(f1)

	// 2) Mislabeled text/plain request & response containing NUL bytes + synthetic PII
	// (tests both inline NUL detection and spilled binary detection).
	mislabeledReq := append(bytes.Repeat([]byte("A"), 700), []byte("\x00User=LiSi_Synthetic_8802;GovID=310101199202028888")...)
	mislabeledResp := append([]byte{0x50, 0x4b, 0x03, 0x04, 0x00}, []byte("Passport=lisi.passport.E98765432")...)
	mislabeledResp = append(mislabeledResp, bytes.Repeat([]byte{0x00, 0x42}, 50*1024)...)
	f2 := newFlow("files.example.test", "POST", "/v1/mislabeled-bin", mislabeledReq, mislabeledResp, withRespType("text/plain"))
	f2.Request.Header.Set("Content-Type", "text/plain")
	tr.record(f2)

	// 3) Multipart form upload carrying a binary PDF attachment with synthetic PII.
	mpBody := []byte(strings.Join([]string{
		"--mpbound99",
		`Content-Disposition: form-data; name="note"`,
		"",
		"normal_note",
		"--mpbound99",
		`Content-Disposition: form-data; name="attachment"; filename="id-scan.pdf"`,
		"Content-Type: application/pdf",
		"",
		"%PDF-1.4\nOwner: WangWu_Multipart_7703\nGovID: 440301199503037777\n%%EOF",
		"--mpbound99--",
		"",
	}, "\r\n"))
	f3 := newFlow("files.example.test", "POST", "/v1/multipart-upload", mpBody, []byte(`{"status":"received"}`), withRespType("application/json"))
	f3.Request.Header.Set("Content-Type", "multipart/form-data; boundary=mpbound99")
	tr.record(f3)

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}

	var buf bytes.Buffer
	if err := tr.ExportHAR(context.Background(), []string{rows[0].ID, rows[1].ID, rows[2].ID}, &buf); err != nil {
		t.Fatalf("ExportHAR() error = %v", err)
	}
	rawHAR := buf.String()

	// Check final HAR file contains NO synthetic PII in plaintext or base64 forms.
	for _, pii := range syntheticPII {
		if strings.Contains(rawHAR, pii) {
			t.Errorf("exported HAR leaked plaintext synthetic PII %q", pii)
		}
		// Check standard & raw base64 encodings of the PII string (and shifted slices
		// to catch base64 alignment offsets).
		b := []byte(pii)
		for offset := 0; offset < 3 && offset+6 <= len(b); offset++ {
			sub := b[offset : len(b)-((len(b)-offset)%3)]
			if len(sub) < 6 {
				continue
			}
			enc := base64.StdEncoding.EncodeToString(sub)
			if strings.Contains(rawHAR, enc) {
				t.Errorf("exported HAR leaked base64-encoded synthetic PII %q (offset %d: %q)", pii, offset, enc)
			}
		}
	}
	// Also verify whole-payload base64 prefixes never appear.
	for name, sample := range map[string][]byte{
		"reqPDF":         reqPDF,
		"respPNG":        respPNG[:64],
		"mislabeledReq":  mislabeledReq[700:],
		"mislabeledResp": mislabeledResp[:64],
	} {
		if b64 := base64.StdEncoding.EncodeToString(sample); strings.Contains(rawHAR, b64) {
			t.Errorf("exported HAR leaked base64 bytes for %s", name)
		}
	}

	var har struct {
		Log struct {
			Comment string `json:"comment"`
			Entries []struct {
				Comment string `json:"comment"`
				Request struct {
					URL      string `json:"url"`
					PostData *struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
						Comment  string `json:"comment"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Content struct {
						Size     int64  `json:"size"`
						MimeType string `json:"mimeType"`
						Encoding string `json:"encoding"`
						Text     string `json:"text"`
						Comment  string `json:"comment"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(buf.Bytes(), &har); err != nil {
		t.Fatalf("exported HAR is not valid JSON: %v", err)
	}
	if !strings.Contains(har.Log.Comment, "omitted 5 body(ies)") || !strings.Contains(har.Log.Comment, "binary") {
		t.Errorf("expected top-level log.comment to note 5 omitted bodies including binary, got %q", har.Log.Comment)
	}

	byPath := make(map[string]int, 3)
	for i, e := range har.Log.Entries {
		switch {
		case strings.Contains(e.Request.URL, "/v1/upload-id"):
			byPath["upload-id"] = i
		case strings.Contains(e.Request.URL, "/v1/mislabeled-bin"):
			byPath["mislabeled-bin"] = i
		case strings.Contains(e.Request.URL, "/v1/multipart-upload"):
			byPath["multipart-upload"] = i
		}
	}
	if len(byPath) != 3 {
		t.Fatalf("missing expected HAR entries: %+v", byPath)
	}

	// Exchange 1: both binary request and binary response omitted with explicit comments.
	e1 := har.Log.Entries[byPath["upload-id"]]
	if e1.Request.PostData == nil || e1.Request.PostData.Text != "" || !strings.Contains(e1.Request.PostData.Comment, BinaryOmitReason) {
		t.Errorf("ex1 binary request should be omitted with binary reason, got %+v", e1.Request.PostData)
	}
	if e1.Response.Content.Text != "" || e1.Response.Content.Encoding != "" || !strings.Contains(e1.Response.Content.Comment, BinaryOmitReason) {
		t.Errorf("ex1 binary response should be omitted without base64 encoding, got %+v", e1.Response.Content)
	}
	if !strings.Contains(e1.Comment, "request") || !strings.Contains(e1.Comment, "response") || !strings.Contains(e1.Comment, BinaryOmitReason) {
		t.Errorf("ex1 entry.comment should note omitted binary request and response, got %q", e1.Comment)
	}

	// Exchange 2: mislabeled text/plain with NUL bytes omitted for both request and response.
	e2 := har.Log.Entries[byPath["mislabeled-bin"]]
	if e2.Request.PostData == nil || e2.Request.PostData.Text != "" || !strings.Contains(e2.Request.PostData.Comment, BinaryOmitReason) {
		t.Errorf("ex2 mislabeled binary request should be omitted, got %+v", e2.Request.PostData)
	}
	if e2.Response.Content.Text != "" || e2.Response.Content.Encoding != "" || !strings.Contains(e2.Response.Content.Comment, BinaryOmitReason) {
		t.Errorf("ex2 mislabeled binary response should be omitted, got %+v", e2.Response.Content)
	}

	// Exchange 3: multipart with binary PDF attachment omitted, JSON text response preserved.
	e3 := har.Log.Entries[byPath["multipart-upload"]]
	if e3.Request.PostData == nil || e3.Request.PostData.Text != "" || !strings.Contains(e3.Request.PostData.Comment, BinaryOmitReason) {
		t.Errorf("ex3 multipart binary upload should be omitted with binary reason, got %+v", e3.Request.PostData)
	}
	if e3.Response.Content.Text != `{"status":"received"}` {
		t.Errorf("ex3 safe JSON response should be preserved, got %q", e3.Response.Content.Text)
	}
}

func TestExportHARSkipsMissingExchangeIDs(t *testing.T) {
	tr, _ := openTraffic(t)

	tr.record(newFlow("api.example.test", "GET", "/v1/first", nil, []byte(`{"n":1}`), withRespType("application/json")))
	tr.record(newFlow("api.example.test", "GET", "/v1/second", nil, []byte(`{"n":2}`), withRespType("application/json")))

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}
	var id1, id2 string
	for _, r := range rows {
		switch {
		case strings.Contains(r.URL, "/v1/first"):
			id1 = r.ID
		case strings.Contains(r.URL, "/v1/second"):
			id2 = r.ID
		}
	}
	if id1 == "" || id2 == "" {
		t.Fatalf("expected both /v1/first and /v1/second rows, got %+v", rows)
	}

	cases := []struct {
		name      string
		ids       []string
		wantPaths []string
	}{
		{
			name:      "leading missing ID",
			ids:       []string{"missing-id", id1},
			wantPaths: []string{"/v1/first"},
		},
		{
			name:      "trailing missing ID",
			ids:       []string{id1, "missing-id"},
			wantPaths: []string{"/v1/first"},
		},
		{
			name:      "middle missing ID",
			ids:       []string{id1, "missing-id", id2},
			wantPaths: []string{"/v1/first", "/v1/second"},
		},
		{
			name:      "all missing IDs",
			ids:       []string{"missing-1", "missing-2"},
			wantPaths: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tr.ExportHAR(context.Background(), tc.ids, &buf); err != nil {
				t.Fatalf("ExportHAR(%v) error = %v", tc.ids, err)
			}

			var har struct {
				Log struct {
					Entries []struct {
						Request struct {
							URL string `json:"url"`
						} `json:"request"`
					} `json:"entries"`
				} `json:"log"`
			}
			if err := json.Unmarshal(buf.Bytes(), &har); err != nil {
				t.Fatalf("ExportHAR(%v) produced invalid JSON: %v\nraw: %s", tc.ids, err, buf.String())
			}
			if len(har.Log.Entries) != len(tc.wantPaths) {
				t.Fatalf("entries len = %d, want %d (raw: %s)", len(har.Log.Entries), len(tc.wantPaths), buf.String())
			}
			for i, wantPath := range tc.wantPaths {
				if !strings.Contains(har.Log.Entries[i].Request.URL, wantPath) {
					t.Errorf("entry[%d].request.url = %q, want substring %q", i, har.Log.Entries[i].Request.URL, wantPath)
				}
			}
		})
	}
}
