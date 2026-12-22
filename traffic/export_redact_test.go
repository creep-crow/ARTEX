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
