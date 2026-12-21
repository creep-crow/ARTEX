package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScrubLogText(t *testing.T) {
	t.Run("synthetic_sample_and_idempotency", func(t *testing.T) {
		in := `url=https://svc_user:synthetic_pass_123@api.example.test/v1/sync?api_key=synthetic_key_9999 Authorization="Bearer synthetic_jwt_token_abcdef123456" Cookie="session=synthetic_cookie_val_7890"`
		want := `url=https://[REDACTED]@api.example.test/v1/sync?api_key=[REDACTED] Authorization="Bearer [REDACTED]" Cookie="session=[REDACTED]"`
		got := scrubLogText(in)
		if got != want {
			t.Fatalf("scrubLogText mismatch:\n got: %s\nwant: %s", got, want)
		}
		if again := scrubLogText(got); again != want {
			t.Fatalf("scrubLogText not idempotent:\n got: %s\nwant: %s", again, want)
		}
	})

	cases := []struct {
		name      string
		in        string
		wantSub   []string
		forbidSub []string
	}{
		{
			name:      "colon_headers_and_set_cookie",
			in:        "Authorization: Bearer synthetic_tok_987654321\nCookie: sid=cookie_secret_1; pref=cookie_secret_2\nSet-Cookie: sid=set_cookie_secret; Path=/; HttpOnly",
			wantSub:   []string{"Authorization: Bearer [REDACTED]", "Cookie: sid=[REDACTED]; pref=[REDACTED]", "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly"},
			forbidSub: []string{"synthetic_tok_987654321", "cookie_secret_1", "cookie_secret_2", "set_cookie_secret"},
		},
		{
			name:      "single_quoted_headers",
			in:        "req Authorization='Basic dXNlcjpzZWNyZXQ=' Cookie='session=single_q_secret'",
			wantSub:   []string{"Authorization='Basic [REDACTED]'", "Cookie='session=[REDACTED]'"},
			forbidSub: []string{"dXNlcjpzZWNyZXQ=", "single_q_secret"},
		},
		{
			name:      "jwt_and_known_tokens",
			in:        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signature_payload_12345 aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghij1234567890",
			wantSub:   []string{"jwt=[REDACTED]", "aws=[REDACTED]", "gh=[REDACTED]"},
			forbidSub: []string{"eyJhbGciOiJIUzI1NiJ9", "AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghij1234567890"},
		},
		{
			name:      "pem_private_key_complete_and_unterminated",
			in:        "key=-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY----- tail=ok",
			wantSub:   []string{"key=[REDACTED] tail=ok"},
			forbidSub: []string{"BEGIN RSA PRIVATE KEY", "MIIEowIBAAKCAQEA1234567890"},
		},
		{
			name:      "malformed_dsn_fallback",
			in:        "dial failed: postgres://svc_admin:bad%zz_secret@127.0.0.1:5432/artex?password=query_secret and postgres://svc_admin:p@ss:word@127.0.0.1:badport/artex",
			wantSub:   []string{"postgres://[REDACTED]@127.0.0.1:5432/artex?password=[REDACTED]", "postgres://[REDACTED]@127.0.0.1:badport/artex"},
			forbidSub: []string{"svc_admin", "bad%zz_secret", "query_secret", "p@ss:word"},
		},
		{
			name:      "non_sensitive_log_preserved",
			in:        "2026/01/02 15:04:05 [http] GET https://example.com/api/v1/health?page=2 200 OK",
			wantSub:   []string{"2026/01/02 15:04:05 [http] GET https://example.com/api/v1/health?page=2 200 OK"},
			forbidSub: []string{"[REDACTED]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scrubLogText(tc.in)
			for _, w := range tc.wantSub {
				if !strings.Contains(got, w) {
					t.Errorf("got %q, want substring %q", got, w)
				}
			}
			for _, f := range tc.forbidSub {
				if strings.Contains(got, f) {
					t.Errorf("got %q, must not contain %q", got, f)
				}
			}
		})
	}
}

func TestLogSinkWriteScrubsAndPreservesContract(t *testing.T) {
	var out bytes.Buffer
	sink := &logSinkT{
		cap:  100,
		subs: map[chan LogLine]struct{}{},
		out:  &out,
	}
	sub, unsub := sink.subscribe()
	defer unsub()

	rawStr := "2026/01/02 15:04:05 [http] error: url=https://svc:s3cr3t@api.example.test/x?api_key=k12345678 Authorization=\"Bearer synthetic_bearer_token_9999\"\n"
	raw := []byte(rawStr)
	rawCopy := append([]byte(nil), raw...)

	n, err := sink.Write(raw)
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if n != len(raw) {
		t.Fatalf("Write returned n=%d, want len(p)=%d", n, len(raw))
	}
	if !bytes.Equal(raw, rawCopy) {
		t.Fatalf("Write mutated input slice in place")
	}

	// Verify stderr passthrough was scrubbed.
	stderrOut := out.String()
	for _, secret := range []string{"svc:s3cr3t", "k12345678", "synthetic_bearer_token_9999"} {
		if strings.Contains(stderrOut, secret) {
			t.Errorf("stderr output leaked %q: %s", secret, stderrOut)
		}
	}
	if !strings.Contains(stderrOut, "https://[REDACTED]@api.example.test/x?api_key=[REDACTED]") {
		t.Errorf("stderr output missing redacted URL: %s", stderrOut)
	}

	// Verify ring buffer entry was scrubbed and tag/level preserved.
	lines, cursor := sink.recent(0, 10)
	if cursor != 1 || len(lines) != 1 {
		t.Fatalf("recent returned len=%d cursor=%d, want 1/1", len(lines), cursor)
	}
	ll := lines[0]
	if ll.Tag != "http" {
		t.Errorf("Tag = %q, want %q", ll.Tag, "http")
	}
	if ll.Level != "error" {
		t.Errorf("Level = %q, want %q", ll.Level, "error")
	}
	if strings.Contains(ll.Text, "s3cr3t") || strings.Contains(ll.Text, "synthetic_bearer_token_9999") {
		t.Errorf("ring entry leaked secret: %s", ll.Text)
	}

	// Verify SSE subscriber received scrubbed line.
	select {
	case streamed := <-sub:
		if streamed.Text != ll.Text || streamed.Tag != "http" || streamed.Level != "error" {
			t.Errorf("subscriber received %+v, want match with %+v", streamed, ll)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSE subscriber line")
	}
}

func TestParseLogRedactedPrefixNotTag(t *testing.T) {
	pemLine := scrubLogText("2026/01/02 15:04:05 -----BEGIN PRIVATE KEY-----\nSECRETKEYDATA\n-----END PRIVATE KEY-----")
	ll := parseLog(pemLine)
	if ll.Tag != "" {
		t.Errorf("parseLog(%q).Tag = %q, want empty string", pemLine, ll.Tag)
	}
	if ll.Text != "[REDACTED]" {
		t.Errorf("parseLog(%q).Text = %q, want [REDACTED]", pemLine, ll.Text)
	}

	tagged := parseLog("2026/01/02 15:04:05 [pg] warn: retrying connection")
	if tagged.Tag != "pg" || tagged.Level != "warn" {
		t.Errorf("normal tagged line parsed as tag=%q level=%q, want pg/warn", tagged.Tag, tagged.Level)
	}
}

func TestLogSinkRestoreAndHistoryScrubLegacyRowsPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	// Insert legacy unmasked rows directly into server_logs to simulate pre-fix data.
	legacy1 := `legacy-row-1 url=https://legacy_user:legacy_pass_1@api.example.test/sync?api_key=legacy_key_1 Authorization="Bearer legacy_bearer_token_1111"`
	legacy2 := `legacy-row-2 Cookie="session=legacy_cookie_2" dsn=postgres://legacy_db:bad%zz_pw@127.0.0.1:5432/artex`

	id1, err := m.pg.InsertLog("info", "sync", legacy1)
	if err != nil {
		t.Fatalf("InsertLog legacy1: %v", err)
	}
	id2, err := m.pg.InsertLog("warn", "pg", legacy2)
	if err != nil {
		t.Fatalf("InsertLog legacy2: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec("DELETE FROM server_logs WHERE id IN ($1, $2)", id1, id2)
	})

	// 1) Verify startup ring restore via SetDB scrubs legacy rows.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var buf bytes.Buffer
	sink := &logSinkT{cap: 200, subs: map[chan LogLine]struct{}{}, out: &buf}
	sink.SetDB(ctx, m.pg)
	defer func() { _ = sink.Flush(context.Background()) }()

	restored, _ := sink.recent(0, 200)
	var found1, found2 *LogLine
	for i := range restored {
		if restored[i].DBID == id1 {
			found1 = &restored[i]
		}
		if restored[i].DBID == id2 {
			found2 = &restored[i]
		}
	}
	if found1 == nil || found2 == nil {
		t.Fatalf("expected restored rows id1=%d id2=%d in ring", id1, id2)
	}
	for _, secret := range []string{"legacy_user:legacy_pass_1", "legacy_key_1", "legacy_bearer_token_1111"} {
		if strings.Contains(found1.Text, secret) {
			t.Errorf("restored row 1 leaked %q: %s", secret, found1.Text)
		}
	}
	for _, secret := range []string{"legacy_cookie_2", "legacy_db", "bad%zz_pw"} {
		if strings.Contains(found2.Text, secret) {
			t.Errorf("restored row 2 leaked %q: %s", secret, found2.Text)
		}
	}

	// 2) Verify GET /api/logs/history scrubs legacy rows and preserves pagination cursors.
	td := t.TempDir()
	srv := New(ctx, m, td, td, td)
	h := srv.Handler()
	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/history?before=%d&limit=10", id2+1), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs/history status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Items   []LogLine `json:"items"`
		HasMore bool      `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal history response: %v", err)
	}

	var hist1, hist2 *LogLine
	for i := range resp.Items {
		if resp.Items[i].DBID == id1 {
			hist1 = &resp.Items[i]
		}
		if resp.Items[i].DBID == id2 {
			hist2 = &resp.Items[i]
		}
	}
	if hist1 == nil || hist2 == nil {
		t.Fatalf("expected history rows id1=%d id2=%d, got %+v", id1, id2, resp.Items)
	}
	if !strings.Contains(hist1.Text, "https://[REDACTED]@api.example.test/sync?api_key=[REDACTED]") ||
		!strings.Contains(hist1.Text, `Authorization="Bearer [REDACTED]"`) {
		t.Errorf("history row 1 not scrubbed as expected: %s", hist1.Text)
	}
	if !strings.Contains(hist2.Text, `Cookie="session=[REDACTED]"`) ||
		!strings.Contains(hist2.Text, "postgres://[REDACTED]@127.0.0.1:5432/artex") {
		t.Errorf("history row 2 not scrubbed as expected: %s", hist2.Text)
	}
}

func TestLogSinkDBWriteErrorStderrScrubbed(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)

	mockDB := &fakeLogDB{
		insertHook: func(level, tag, text string, call int) error {
			return errors.New(`dial postgres://db_admin:super_secret_pw@127.0.0.1:5432/artex failed Authorization="Bearer secret_err_token_1234"`)
		},
	}

	sink.setDB(context.Background(), mockDB)
	_, _ = sink.Write([]byte("2026/01/01 00:00:00 [pg] trigger insert error\n"))

	flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	if got := mockDB.insertCalls.Load(); got != logInsertMaxRetries+1 {
		t.Fatalf("insertCalls = %d, want %d", got, logInsertMaxRetries+1)
	}

	errText := stderr.String()
	for _, secret := range []string{"db_admin", "super_secret_pw", "secret_err_token_1234"} {
		if strings.Contains(errText, secret) {
			t.Errorf("stderr output leaked %q: %s", secret, errText)
		}
	}
	if !strings.Contains(errText, "[logsink] db write: dial postgres://[REDACTED]@127.0.0.1:5432/artex failed") ||
		!strings.Contains(errText, `Authorization="Bearer [REDACTED]"`) {
		t.Errorf("stderr output not scrubbed as expected: %q", errText)
	}
}
