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
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplayByExchangeIDWithSpilledBlob(t *testing.T) {
	var gotBody []byte
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Test-Token")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo-Len", fmt.Sprintf("%d", len(gotBody)))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	tr, _ := openTraffic(t)
	// Exceed maxInlineBody (256 KiB) so the request body spills to _blobs.
	bigReq := bytes.Repeat([]byte("A1B2C3D4"), 40*1024) // 320 KiB
	f := newFlow(u.Host, "POST", "/submit?k=v", bigReq, []byte(`{"old":1}`))
	f.Request.Header.Set("X-Test-Token", "secret-123")
	tr.record(f)

	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("Page() = %d, err=%v", len(rows), err)
	}

	// Default AllowLocal=false must block loopback target.
	_, err = tr.Replay(context.Background(), ReplayRequest{
		ExchangeID: rows[0].ID,
	})
	if !errors.Is(err, ErrLocalTargetBlocked) {
		t.Fatalf("expected ErrLocalTargetBlocked, got %v", err)
	}

	// With AllowLocal=true, replay resolves the full spilled blob body.
	res, err := tr.Replay(context.Background(), ReplayRequest{
		ExchangeID: rows[0].ID,
		AllowLocal: true,
	})
	if err != nil {
		t.Fatalf("Replay() error = %v", err)
	}
	if res.Status != http.StatusCreated {
		t.Fatalf("status = %d, want 201", res.Status)
	}
	if gotHeader != "secret-123" {
		t.Fatalf("X-Test-Token = %q, want secret-123", gotHeader)
	}
	if !bytes.Equal(gotBody, bigReq) {
		t.Fatalf("replayed body len = %d, want %d (full spilled blob)", len(gotBody), len(bigReq))
	}
	if res.Body != `{"ok":true}` {
		t.Fatalf("response body = %q", res.Body)
	}
}

func TestReplayEditedRawRequestAndRedirectsAndLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "method=%s cl=%d auth=%s body=%s", r.Method, r.ContentLength, r.Header.Get("Authorization"), string(body))
		case "/redir":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("landed"))
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bytes.Repeat([]byte("Z"), 4096))
		case "/slow":
			time.Sleep(1500 * time.Millisecond)
			_, _ = w.Write([]byte("late"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tr, _ := openTraffic(t)

	// 1) Edited raw request with stale Content-Length should send exact new body length.
	raw := fmt.Sprintf("POST /echo HTTP/1.1\nHost: %s\nAuthorization: Bearer edited\nContent-Length: 1\n\n{\"hello\":\"world\"}", u.Host)
	res, err := tr.Replay(context.Background(), ReplayRequest{
		RawRequest: raw,
		Scheme:     "http",
		AllowLocal: true,
	})
	if err != nil {
		t.Fatalf("Replay(echo) error = %v", err)
	}
	want := `method=POST cl=17 auth=Bearer edited body={"hello":"world"}`
	if res.Body != want {
		t.Fatalf("echo body = %q, want %q", res.Body, want)
	}

	// 2) Redirects disabled by default, enabled when FollowRedirects=true.
	redirRaw := fmt.Sprintf("GET /redir HTTP/1.1\nHost: %s\n\n", u.Host)
	resNoFollow, err := tr.Replay(context.Background(), ReplayRequest{
		RawRequest:      redirRaw,
		Scheme:          "http",
		FollowRedirects: false,
		AllowLocal:      true,
	})
	if err != nil {
		t.Fatalf("Replay(redir nofollow) error = %v", err)
	}
	if resNoFollow.Status != http.StatusFound {
		t.Fatalf("status without follow = %d, want 302", resNoFollow.Status)
	}

	resFollow, err := tr.Replay(context.Background(), ReplayRequest{
		RawRequest:      redirRaw,
		Scheme:          "http",
		FollowRedirects: true,
		AllowLocal:      true,
	})
	if err != nil {
		t.Fatalf("Replay(redir follow) error = %v", err)
	}
	if resFollow.Status != http.StatusOK || resFollow.Body != "landed" {
		t.Fatalf("follow result = (%d, %q), want (200, landed)", resFollow.Status, resFollow.Body)
	}

	// 3) MaxResponseBytes truncation.
	bigRaw := fmt.Sprintf("GET /big HTTP/1.1\nHost: %s\n\n", u.Host)
	resBig, err := tr.Replay(context.Background(), ReplayRequest{
		RawRequest:       bigRaw,
		Scheme:           "http",
		MaxResponseBytes: 1024,
		AllowLocal:       true,
	})
	if err != nil {
		t.Fatalf("Replay(big) error = %v", err)
	}
	if !resBig.Truncated || resBig.BodySize != 1024 {
		t.Fatalf("expected truncated=true size=1024, got truncated=%v size=%d", resBig.Truncated, resBig.BodySize)
	}

	// 4) Timeout enforcement.
	slowRaw := fmt.Sprintf("GET /slow HTTP/1.1\nHost: %s\n\n", u.Host)
	_, err = tr.Replay(context.Background(), ReplayRequest{
		RawRequest: slowRaw,
		Scheme:     "http",
		TimeoutMS:  1000,
		AllowLocal: true,
	})
	if err == nil {
		t.Fatal("expected timeout error for slow endpoint, got nil")
	}
}

func TestReplayRoutesThroughUpstreamProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"via_proxy":true,"target":%q}`, r.URL.String())
	}))
	defer proxySrv.Close()

	tr, _ := openTraffic(t)
	if err := tr.SetUpstreamProxy(proxySrv.URL); err != nil {
		t.Fatalf("SetUpstreamProxy() error = %v", err)
	}

	raw := "GET /check HTTP/1.1\nHost: example.invalid\n\n"
	res, err := tr.Replay(context.Background(), ReplayRequest{
		RawRequest: raw,
		Scheme:     "http",
	})
	if err != nil {
		t.Fatalf("Replay via upstream error = %v", err)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("proxyHits = %d, want 1", proxyHits.Load())
	}
	if !strings.Contains(res.Body, `"via_proxy":true`) {
		t.Fatalf("unexpected proxy response: %q", res.Body)
	}
}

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

	// Find entries by URL (order depends on ts/id).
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
	if len(entry1.Request.Cookies) != 2 || len(entry1.Response.Cookies) != 1 {
		t.Fatalf("unexpected cookies: req=%+v resp=%+v", entry1.Request.Cookies, entry1.Response.Cookies)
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
