package traffic

import (
	"bytes"
	"strings"
	"testing"
)

func TestExportRedactorSyntheticSecrets(t *testing.T) {
	r := DefaultExportRedactor()

	// 1. Headers & HTTP head blocks
	reqHead := strings.Join([]string{
		"POST /api/v1/profile?access_token=synthetic_query_token_111&page=2 HTTP/1.1",
		"Host: target.example.test",
		"Authorization: Bearer synthetic_bearer_token_1234567890",
		"Cookie: session=synthetic_session_value_abcdef; theme=dark",
		"Content-Type: application/json",
	}, "\r\n")
	redactedReq := r.RedactHTTPHead(reqHead, true)
	for _, secret := range []string{
		"synthetic_query_token_111",
		"synthetic_bearer_token_1234567890",
		"synthetic_session_value_abcdef",
	} {
		if strings.Contains(redactedReq, secret) {
			t.Fatalf("RedactHTTPHead(req) leaked %q in:\n%s", secret, redactedReq)
		}
	}
	for _, want := range []string{
		"POST /api/v1/profile?access_token=[REDACTED]&page=2 HTTP/1.1",
		"Authorization: Bearer [REDACTED]",
		"Cookie: session=[REDACTED]; theme=[REDACTED]",
		"Content-Type: application/json",
	} {
		if !strings.Contains(redactedReq, want) {
			t.Fatalf("RedactHTTPHead(req) missing %q in:\n%s", want, redactedReq)
		}
	}

	respHead := strings.Join([]string{
		"HTTP/1.1 200 OK",
		"Content-Type: application/json",
		"Set-Cookie: session=synthetic_new_session_987654; Path=/; HttpOnly",
	}, "\r\n")
	redactedResp := r.RedactHTTPHead(respHead, false)
	if strings.Contains(redactedResp, "synthetic_new_session_987654") {
		t.Fatalf("RedactHTTPHead(resp) leaked cookie in:\n%s", redactedResp)
	}
	if !strings.Contains(redactedResp, "Set-Cookie: session=[REDACTED]; Path=/; HttpOnly") {
		t.Fatalf("RedactHTTPHead(resp) missing expected Set-Cookie redaction:\n%s", redactedResp)
	}
	if got := ExtractHTTPContentType(respHead); got != "application/json" {
		t.Fatalf("ExtractHTTPContentType = %q, want application/json", got)
	}

	// 2. Free-form text (Summary / Evidence / Report / Note)
	freeText := strings.Join([]string{
		"Repro steps against https://target.example.test/api?access_token=synthetic_query_token_222&view=1",
		"Authorization: Bearer synthetic_bearer_token_1234567890",
		"Cookie: session=synthetic_session_value_abcdef",
		"Set-Cookie: session=synthetic_new_session_987654; HttpOnly",
		`Body: {"api_key":"synthetic_api_key_555","ok":true}`,
	}, "\n")
	redactedText := r.RedactText(freeText)
	for _, secret := range []string{
		"synthetic_query_token_222",
		"synthetic_bearer_token_1234567890",
		"synthetic_session_value_abcdef",
		"synthetic_new_session_987654",
		"synthetic_api_key_555",
	} {
		if strings.Contains(redactedText, secret) {
			t.Fatalf("RedactText leaked %q in:\n%s", secret, redactedText)
		}
	}
	for _, want := range []string{
		"access_token=[REDACTED]&view=1",
		"Authorization: Bearer [REDACTED]",
		"Cookie: session=[REDACTED]",
		"Set-Cookie: session=[REDACTED]; HttpOnly",
		`"api_key":"[REDACTED]"`,
	} {
		if !strings.Contains(redactedText, want) {
			t.Fatalf("RedactText missing %q in:\n%s", want, redactedText)
		}
	}

	// 3. Body stream fail-closed on binary and >4 MiB
	binRes, err := r.RedactStream(bytes.NewReader([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01}), "image/png")
	if err != nil || !binRes.Omitted || binRes.OmitReason == "" {
		t.Fatalf("expected binary stream omission, got res=%+v err=%v", binRes, err)
	}
	oversized := bytes.Repeat([]byte("a"), int(MaxRedactBodyBytes)+10)
	overRes, err := r.RedactStream(bytes.NewReader(oversized), "text/plain")
	if err != nil || !overRes.Omitted || overRes.OmitReason == "" {
		t.Fatalf("expected oversized stream omission, got res=%+v err=%v", overRes, err)
	}

	// 4. JSONL stream redaction (including secrets & oversized line fail-closed)
	jsonlInput := strings.Join([]string{
		`{"role":"user","header":"Authorization: Bearer synthetic_bearer_token_1234567890","api_key":"synthetic_api_key_999"}`,
		`{"url":"https://example.test/x?access_token=synthetic_tok_888","cookie":"session=synthetic_sess_777"}`,
	}, "\n") + "\n"
	var jsonlOut bytes.Buffer
	if err := r.RedactJSONLStream(strings.NewReader(jsonlInput), &jsonlOut); err != nil {
		t.Fatalf("RedactJSONLStream error: %v", err)
	}
	gotJSONL := jsonlOut.String()
	for _, secret := range []string{
		"synthetic_bearer_token_1234567890",
		"synthetic_api_key_999",
		"synthetic_tok_888",
		"synthetic_sess_777",
	} {
		if strings.Contains(gotJSONL, secret) {
			t.Fatalf("RedactJSONLStream leaked %q in:\n%s", secret, gotJSONL)
		}
	}
	if !strings.Contains(gotJSONL, RedactedPlaceholder) {
		t.Fatalf("RedactJSONLStream missing placeholder in:\n%s", gotJSONL)
	}
}

func TestExportRedactorPreservesNumericTokenCounters(t *testing.T) {
	r := DefaultExportRedactor()
	raw := []byte(`{"input_tokens":120,"output_tokens":45,"total_tokens":165,"access_token":"secret_tok_123","tokens":["secret_a","secret_b"]}`)
	got, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON error: %v", err)
	}
	s := string(got)
	for _, want := range []string{`"input_tokens":120`, `"output_tokens":45`, `"total_tokens":165`, `"access_token":"[REDACTED]"`, `"tokens":"[REDACTED]"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("RedactJSON missing %s in %s", want, s)
		}
	}
	for _, leak := range []string{"secret_tok_123", "secret_a", "secret_b"} {
		if strings.Contains(s, leak) {
			t.Fatalf("RedactJSON leaked %s in %s", leak, s)
		}
	}
}

func TestRedactTextPatternsCoversAllProviderTokens(t *testing.T) {
	tokens := []string{
		"sk-1234567890abcdef1234",
		"sk-ant-api03-abcdefghijklmno",
		"sk-proj-abcdef1234567890",
		"ASIAIOSFODNN7EXAMPLE",
		"AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
		"pk_live_1234567890abcdef",
		"sk_test_1234567890abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghij123456",
		"xoxb-1234567890-abcdef",
	}

	input := "tokens: " + strings.Join(tokens, " ") + " ok"
	got := RedactTextPatterns(input)
	for _, tok := range tokens {
		if strings.Contains(got, tok) {
			t.Errorf("RedactTextPatterns leaked %q in %q", tok, got)
		}
		if !looksLikeSecretValue(tok) {
			t.Errorf("looksLikeSecretValue(%q) = false, want true", tok)
		}
	}
	if !strings.Contains(got, RedactedPlaceholder) || !strings.HasSuffix(got, " ok") {
		t.Errorf("unexpected RedactTextPatterns output: %q", got)
	}
}

func TestJSONRedactionParity(t *testing.T) {
	r := DefaultExportRedactor()

	t.Run("malformed JSON", func(t *testing.T) {
		raw := []byte(`{"user":"alice","password":"synthetic_secret_value`)
		if got, ok := redactJSONBody(raw); ok || got != nil {
			t.Fatalf("redactJSONBody(malformed) = (%q, %v), want (nil, false)", got, ok)
		}
		got, err := r.RedactJSON(raw)
		if err == nil || got != nil {
			t.Fatalf("RedactJSON(malformed) = (%q, %v), want (nil, error)", got, err)
		}
		if !strings.HasPrefix(err.Error(), "parse JSON for redaction:") {
			t.Fatalf("RedactJSON(malformed) err = %q, want prefix %q", err.Error(), "parse JSON for redaction:")
		}
	})

	t.Run("trailing tokens", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  string
		}{
			{name: "extra JSON object", raw: `{"ok":true}{"extra":1}`},
			{name: "trailing garbage", raw: `{"ok":true} trailing`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := []byte(tc.raw)
				if got, ok := redactJSONBody(raw); ok || got != nil {
					t.Fatalf("redactJSONBody(%s) = (%q, %v), want (nil, false)", tc.name, got, ok)
				}
				got, err := r.RedactJSON(raw)
				if err == nil || got != nil {
					t.Fatalf("RedactJSON(%s) = (%q, %v), want (nil, error)", tc.name, got, err)
				}
				if err.Error() != "trailing data in JSON for redaction" {
					t.Fatalf("RedactJSON(%s) err = %q, want %q", tc.name, err.Error(), "trailing data in JSON for redaction")
				}
			})
		}
	})

	t.Run("whitespace-only input", func(t *testing.T) {
		for _, raw := range [][]byte{[]byte(""), []byte("   \t\r\n  ")} {
			if got, ok := redactJSONBody(raw); ok || got != nil {
				t.Fatalf("redactJSONBody(%q) = (%q, %v), want (nil, false)", raw, got, ok)
			}
			got, err := r.RedactJSON(raw)
			if err != nil {
				t.Fatalf("RedactJSON(%q) unexpected error: %v", raw, err)
			}
			if !bytes.Equal(got, raw) {
				t.Fatalf("RedactJSON(%q) = %q, want original bytes unchanged", raw, got)
			}
		}
	})

	t.Run("unchanged fast path", func(t *testing.T) {
		raw := []byte("{\n  \"id\": 9007199254740993,\n  \"input_tokens\": 42,\n  \"note\": \"a < b & c > d\"\n}")
		gotBody, ok := redactJSONBody(raw)
		if !ok {
			t.Fatalf("redactJSONBody(unchanged) ok = false, want true")
		}
		if !bytes.Equal(gotBody, raw) {
			t.Fatalf("redactJSONBody(unchanged) = %q, want exact original bytes %q", gotBody, raw)
		}
		gotExport, err := r.RedactJSON(raw)
		if err != nil {
			t.Fatalf("RedactJSON(unchanged) error: %v", err)
		}
		if !bytes.Equal(gotExport, raw) {
			t.Fatalf("RedactJSON(unchanged) = %q, want exact original bytes %q", gotExport, raw)
		}
	})

	t.Run("HTML characters unescaped and no trailing newline", func(t *testing.T) {
		raw := []byte(`{"expr":"a < b & c > d","api_key":"synthetic_secret_123"}`)
		gotBody, ok := redactJSONBody(raw)
		if !ok {
			t.Fatalf("redactJSONBody(html) ok = false, want true")
		}
		gotExport, err := r.RedactJSON(raw)
		if err != nil {
			t.Fatalf("RedactJSON(html) error: %v", err)
		}
		for label, got := range map[string][]byte{"redactJSONBody": gotBody, "RedactJSON": gotExport} {
			s := string(got)
			if strings.HasSuffix(s, "\n") {
				t.Fatalf("%s unexpectedly ended with newline: %q", label, s)
			}
			if !strings.Contains(s, `"expr":"a < b & c > d"`) {
				t.Fatalf("%s escaped HTML characters in %q", label, s)
			}
			if !strings.Contains(s, `"api_key":"[REDACTED]"`) || strings.Contains(s, "synthetic_secret_123") {
				t.Fatalf("%s failed to redact api_key in %q", label, s)
			}
		}
		if !bytes.Equal(gotBody, gotExport) {
			t.Fatalf("output mismatch: redactJSONBody=%q vs RedactJSON=%q", gotBody, gotExport)
		}
	})

	t.Run("numeric token counters and sensitive keys", func(t *testing.T) {
		raw := []byte(`{"usage":{"input_tokens":120,"output_tokens":45,"total_tokens":165,"prompt_token_count":99,"tokens_used":200,"big_id":9007199254740993},"access_token":"synthetic_tok_123","tokens":["synthetic_a","synthetic_b"],"empty_secret":"","null_secret":null}`)
		gotBody, ok := redactJSONBody(raw)
		if !ok {
			t.Fatalf("redactJSONBody(counters) ok = false, want true")
		}
		gotExport, err := r.RedactJSON(raw)
		if err != nil {
			t.Fatalf("RedactJSON(counters) error: %v", err)
		}
		if !bytes.Equal(gotBody, gotExport) {
			t.Fatalf("output mismatch: redactJSONBody=%q vs RedactJSON=%q", gotBody, gotExport)
		}
		s := string(gotBody)
		for _, want := range []string{
			`"input_tokens":120`,
			`"output_tokens":45`,
			`"total_tokens":165`,
			`"prompt_token_count":99`,
			`"tokens_used":200`,
			`"big_id":9007199254740993`,
			`"access_token":"[REDACTED]"`,
			`"tokens":"[REDACTED]"`,
			`"empty_secret":""`,
			`"null_secret":null`,
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("missing %s in %s", want, s)
			}
		}
		for _, leak := range []string{"synthetic_tok_123", "synthetic_a", "synthetic_b"} {
			if strings.Contains(s, leak) {
				t.Fatalf("leaked %s in %s", leak, s)
			}
		}
	})

	t.Run("leaf string redaction callbacks", func(t *testing.T) {
		// Shared leaf redaction: URL query credentials and provider secret patterns.
		shared := []byte(`{"url":"https://target.example.test/api?access_token=synthetic_url_tok_1&page=2","items":["token sk-1234567890abcdef1234 ok"]}`)
		gotBody, ok := redactJSONBody(shared)
		if !ok {
			t.Fatalf("redactJSONBody(shared leaves) ok = false, want true")
		}
		gotExport, err := r.RedactJSON(shared)
		if err != nil {
			t.Fatalf("RedactJSON(shared leaves) error: %v", err)
		}
		if !bytes.Equal(gotBody, gotExport) {
			t.Fatalf("shared leaf output mismatch: redactJSONBody=%q vs RedactJSON=%q", gotBody, gotExport)
		}
		s := string(gotBody)
		for _, leak := range []string{"synthetic_url_tok_1", "sk-1234567890abcdef1234"} {
			if strings.Contains(s, leak) {
				t.Fatalf("shared leaf redaction leaked %s in %s", leak, s)
			}
		}
		if !strings.Contains(s, `access_token=[REDACTED]&page=2`) {
			t.Fatalf("shared leaf redaction did not mask URL token in %s", s)
		}

		// Caller-specific leaf callback: ExportRedactor.RedactText redacts embedded
		// HTTP header lines and inline URLs inside prose, whereas redactStringValue
		// only applies RedactURL to full http(s) strings plus RedactTextPatterns.
		embedded := []byte(`{"note":"Cookie: session=synthetic_cookie_val_42; see https://target.example.test/x?access_token=synthetic_inline_tok_9"}`)
		gotExportEmbedded, err := r.RedactJSON(embedded)
		if err != nil {
			t.Fatalf("RedactJSON(embedded) error: %v", err)
		}
		exportStr := string(gotExportEmbedded)
		for _, leak := range []string{"synthetic_cookie_val_42", "synthetic_inline_tok_9"} {
			if strings.Contains(exportStr, leak) {
				t.Fatalf("RedactJSON(embedded) leaked %s in %s", leak, exportStr)
			}
		}
		if !strings.Contains(exportStr, "Cookie: session=[REDACTED]") {
			t.Fatalf("RedactJSON(embedded) missing redacted Cookie header in %s", exportStr)
		}

		// Disabled ExportRedactor remains a pass-through.
		noop := NoopExportRedactor()
		rawNoop := []byte(`{"api_key":"synthetic_secret_noop"}`)
		gotNoop, err := noop.RedactJSON(rawNoop)
		if err != nil {
			t.Fatalf("NoopExportRedactor.RedactJSON error: %v", err)
		}
		if !bytes.Equal(gotNoop, rawNoop) {
			t.Fatalf("NoopExportRedactor.RedactJSON = %q, want %q", gotNoop, rawNoop)
		}
	})
}
