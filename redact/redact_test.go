package redact

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDefaultRedactsCommonSecretsAndHeaders(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		mustHide  []string
		mustKeep  []string
		validJSON bool
	}{
		{
			name:     "authorization bearer and basic headers",
			input:    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345\nProxy-Authorization: Basic dXNlcjpzZWNyZXRwYXNz\n",
			mustHide: []string{"eyJhbGciOiJIUzI1NiJ9", "dXNlcjpzZWNyZXRwYXNz"},
			mustKeep: []string{"Authorization: Bearer " + Placeholder, "Proxy-Authorization: Basic " + Placeholder},
		},
		{
			name:      "provider api keys and json fields",
			input:     `{"api_key":"super-secret-val","x-api-key":"hdr-secret","model":"claude-3","input_tokens":123,"prompt":"use sk-ant-api03-abcdefghijklmno and AKIAIOSFODNN7EXAMPLE"}`,
			mustHide:  []string{"super-secret-val", "hdr-secret", "sk-ant-api03-abcdefghijklmno", "AKIAIOSFODNN7EXAMPLE"},
			mustKeep:  []string{`"model":"claude-3"`, `"input_tokens":123`, Placeholder},
			validJSON: true,
		},
		{
			name:     "github slack google and postgres url credentials",
			input:    "ghp_1234567890abcdefghij123456 xoxb-1234567890-abcdef postgres://admin:s3cr3tpw@10.0.0.1:5432/prod",
			mustHide: []string{"ghp_1234567890abcdefghij123456", "xoxb-1234567890-abcdef", "s3cr3tpw"},
			mustKeep: []string{"postgres://admin:" + Placeholder + "@10.0.0.1:5432/prod"},
		},
		{
			name:     "pem private key",
			input:    "prefix -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY----- suffix",
			mustHide: []string{"MIIEowIBAAKCAQEA", "BEGIN RSA PRIVATE KEY"},
			mustKeep: []string{"prefix " + Placeholder + " suffix"},
		},
	}

	r := Default()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Redact(tc.input)
			for _, secret := range tc.mustHide {
				if strings.Contains(got, secret) {
					t.Errorf("secret %q leaked in %q", secret, got)
				}
			}
			for _, keep := range tc.mustKeep {
				if !strings.Contains(got, keep) {
					t.Errorf("expected %q in %q", keep, got)
				}
			}
			if tc.validJSON && !json.Valid([]byte(got)) {
				t.Errorf("redacted JSON is invalid: %s", got)
			}
		})
	}
}

func TestCustomPIIPatternsAndInvalidRegex(t *testing.T) {
	if _, err := New([]string{"[unclosed"}); err == nil {
		t.Fatal("expected error for invalid regex pattern")
	}

	patterns := ParsePatterns("\n  \\b\\d{3}-\\d{2}-\\d{4}\\b  \n\n  [A-Za-z0-9._%+-]+@corp\\.internal  \n")
	if len(patterns) != 2 {
		t.Fatalf("ParsePatterns len=%d want 2", len(patterns))
	}
	r, err := New(patterns)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	input := `{"msg":"contact alice@corp.internal ssn 123-45-6789 with sk-proj-abcdef1234567890"}`
	got := r.Redact(input)
	for _, secret := range []string{"alice@corp.internal", "123-45-6789", "sk-proj-abcdef1234567890"} {
		if strings.Contains(got, secret) {
			t.Errorf("pattern %q was not redacted: %s", secret, got)
		}
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("redacted output is not valid JSON: %s", got)
	}
}

func TestRedactJSONFields(t *testing.T) {
	r, err := New([]string{`\bCUST-\d{6}\b`})
	if err != nil {
		t.Fatal(err)
	}
	row := []byte(`{"id":1,"model":"m","request_body":"Bearer tok_secret_987654321 CUST-123456","response_body":null,"raw_request":"safe","raw_response":"api_key=mysecretvalue"}`)
	got, err := r.RedactJSONFields(row, "request_body", "response_body", "raw_request", "raw_response")
	if err != nil {
		t.Fatalf("RedactJSONFields: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(got, &obj); err != nil {
		t.Fatalf("unmarshal redacted row: %v", err)
	}
	if strings.Contains(obj["request_body"].(string), "tok_secret_987654321") || strings.Contains(obj["request_body"].(string), "CUST-123456") {
		t.Errorf("request_body not redacted: %v", obj["request_body"])
	}
	if obj["response_body"] != nil {
		t.Errorf("null response_body should remain nil, got %v", obj["response_body"])
	}
	if obj["raw_request"] != "safe" {
		t.Errorf("safe raw_request altered: %v", obj["raw_request"])
	}
	if strings.Contains(obj["raw_response"].(string), "mysecretvalue") {
		t.Errorf("raw_response not redacted: %v", obj["raw_response"])
	}
}

func TestSharedCoreHelpersAndProviderTokens(t *testing.T) {
	tokens := []string{
		"sk-ant-api03-abcdefghijklmno",
		"sk-proj-abcdef1234567890",
		"sk-1234567890abcdef1234",
		"sk_live_1234567890abcdef",
		"pk_test_1234567890abcdef",
		"ghp_1234567890abcdefghij123456",
		"github_pat_1234567890abcdefghij123456",
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
		"xoxb-1234567890-abcdef",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678",
	}

	joined := strings.Join(tokens, " ")
	gotCore := RedactCorePatterns(joined)
	for _, tok := range tokens {
		if strings.Contains(gotCore, tok) {
			t.Errorf("RedactCorePatterns leaked %q in %q", tok, gotCore)
		}
		if !LooksLikeSecretValue(tok) {
			t.Errorf("LooksLikeSecretValue(%q) = false, want true", tok)
		}
	}
	if LooksLikeSecretValue("normal-non-secret-value") || LooksLikeSecretValue("") {
		t.Errorf("LooksLikeSecretValue returned true for benign input")
	}
	if !LooksLikeSecretValue("Digest synthetic_digest_123456") {
		t.Errorf("LooksLikeSecretValue should match standalone Digest auth scheme")
	}

	// Standalone auth scheme scrubbing is opt-in via RedactAuthSchemes / CoreOptions.AuthSchemes.
	authInput := "Bearer synthetic_bearer_12345678 Basic dXNlcjpwYXNzMTIz Digest synthetic_digest_123456"
	if got := RedactCorePatterns(authInput); got != authInput {
		t.Errorf("RedactCorePatterns unexpectedly altered standalone auth schemes: %q", got)
	}
	gotAuth := RedactAuthSchemes(authInput)
	for _, want := range []string{"Bearer " + Placeholder, "Basic " + Placeholder, "Digest " + Placeholder} {
		if !strings.Contains(gotAuth, want) {
			t.Errorf("RedactAuthSchemes missing %q in %q", want, gotAuth)
		}
	}

	// Unterminated PEM scrubbing is opt-in so raw JSON inputs remain valid under Default().Redact.
	unterminatedJSON := `{"msg":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"}`
	gotJSON := Default().Redact(unterminatedJSON)
	if !json.Valid([]byte(gotJSON)) {
		t.Fatalf("Default().Redact produced invalid JSON for unterminated PEM: %s", gotJSON)
	}
	gotUnterm := RedactCore("prefix -----BEGIN PRIVATE KEY-----\ntruncated_body", CoreOptions{UnterminatedPEM: true})
	if gotUnterm != "prefix "+Placeholder {
		t.Errorf("RedactCore(UnterminatedPEM) = %q, want %q", gotUnterm, "prefix "+Placeholder)
	}
	if gotHelper := RedactUnterminatedPEM("-----BEGIN PRIVATE KEY-----\ntruncated"); gotHelper != Placeholder {
		t.Errorf("RedactUnterminatedPEM = %q, want %q", gotHelper, Placeholder)
	}
}

func TestRedactJSON(t *testing.T) {
	raw := []byte(`{
		"command": "curl -H 'Authorization: Bearer PRIVATE_SAMPLE_TOKEN_0001' https://user:SYNTHETIC_PRIVATE_PLACEHOLDER@example.invalid",
		"api_key": "PRIVATE_SAMPLE_TOKEN_0001",
		"headers": {
			"Authorization": "Bearer PRIVATE_SAMPLE_TOKEN_0001",
			"X-Api-Key": "SYNTHETIC_PRIVATE_PLACEHOLDER",
			"Accept": "application/json"
		},
		"items": ["safe", "password=SYNTHETIC_PRIVATE_PLACEHOLDER"],
		"conv_agent_key": "mainagent",
		"api_key_hint": "sk-...1234",
		"has_api_key": true,
		"input_tokens": 123,
		"big_id": 9007199254740993
	}`)

	got, err := Default().RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if !json.Valid(got) {
		t.Fatalf("RedactJSON produced invalid JSON: %s", string(got))
	}
	gotStr := string(got)
	for _, secret := range []string{"PRIVATE_SAMPLE_TOKEN_0001", "SYNTHETIC_PRIVATE_PLACEHOLDER"} {
		if strings.Contains(gotStr, secret) {
			t.Errorf("secret %q leaked in %s", secret, gotStr)
		}
	}
	for _, keep := range []string{
		`"conv_agent_key":"mainagent"`,
		`"api_key_hint":"sk-...1234"`,
		`"has_api_key":true`,
		`"input_tokens":123`,
		`"big_id":9007199254740993`,
		`"Accept":"application/json"`,
		`"api_key":"[REDACTED]"`,
		`"X-Api-Key":"[REDACTED]"`,
		`"Authorization":"Bearer [REDACTED]"`,
	} {
		if !strings.Contains(gotStr, keep) {
			t.Errorf("expected %s in %s", keep, gotStr)
		}
	}

	// Clean payloads should be returned untouched without unnecessary re-encoding.
	clean := []byte(`{"command":"echo ok","big_id":9007199254740993}`)
	gotClean, err := Default().RedactJSON(clean)
	if err != nil {
		t.Fatalf("RedactJSON(clean): %v", err)
	}
	if string(gotClean) != string(clean) {
		t.Errorf("clean JSON altered: got %s want %s", string(gotClean), string(clean))
	}
}

func TestRedactSensitiveArraysAndHTTPHeaderMap(t *testing.T) {
	// Exact regression payload from review: sensitive fields represented as arrays
	// (the standard JSON form of Go http.Header).
	regression := []byte(`{"headers":{"Cookie":["synthetic_session=REVIEW_SYNTH_1"],"X-Api-Key":["REVIEW_SYNTH_2"]},"password":["REVIEW_SYNTH_3"]}`)

	gotJSON, err := Default().RedactJSON(regression)
	if err != nil {
		t.Fatalf("RedactJSON(regression): %v", err)
	}
	if !json.Valid(gotJSON) {
		t.Fatalf("RedactJSON(regression) invalid JSON: %s", string(gotJSON))
	}
	gotStr := Default().Redact(string(regression))
	if !json.Valid([]byte(gotStr)) {
		t.Fatalf("Redact(regression) invalid JSON: %s", gotStr)
	}
	for label, out := range map[string]string{"RedactJSON": string(gotJSON), "Redact": gotStr} {
		for _, secret := range []string{"REVIEW_SYNTH_1", "REVIEW_SYNTH_2", "REVIEW_SYNTH_3", "synthetic_session="} {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q in %s", label, secret, out)
			}
		}
		for _, want := range []string{`"Cookie":["[REDACTED]"]`, `"X-Api-Key":["[REDACTED]"]`, `"password":["[REDACTED]"]`} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %s in %s", label, want, out)
			}
		}
	}

	// Marshaled Go http.Header alongside numeric token counters and non-secret headers.
	hdr := http.Header{}
	hdr.Add("Cookie", "synthetic_session=REVIEW_SYNTH_1")
	hdr.Add("Cookie", "csrf_token=REVIEW_SYNTH_4")
	hdr.Set("X-Api-Key", "REVIEW_SYNTH_2")
	hdr.Add("Authorization", "Bearer REVIEW_SYNTH_5")
	hdr.Add("Authorization", "opaque_review_secret")
	hdr.Set("Accept", "application/json")
	hdr.Set("Content-Type", "application/json")

	payload := map[string]any{
		"headers":       hdr,
		"password":      []string{"REVIEW_SYNTH_3", ""},
		"input_tokens":  123,
		"output_tokens": 456,
		"token":         789,
		"token_counts":  []int{10, 20},
		"big_id":        int64(9007199254740993),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	redJSON, err := Default().RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON(http.Header): %v", err)
	}
	if !json.Valid(redJSON) {
		t.Fatalf("RedactJSON(http.Header) invalid JSON: %s", string(redJSON))
	}
	redStr := Default().Redact(string(raw))
	if !json.Valid([]byte(redStr)) {
		t.Fatalf("Redact(http.Header) invalid JSON: %s", redStr)
	}

	for label, out := range map[string]string{"RedactJSON": string(redJSON), "Redact": redStr} {
		for _, secret := range []string{"REVIEW_SYNTH_1", "REVIEW_SYNTH_2", "REVIEW_SYNTH_3", "REVIEW_SYNTH_4", "REVIEW_SYNTH_5", "opaque_review_secret"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q in %s", label, secret, out)
			}
		}
		for _, keep := range []string{
			`"Cookie":["[REDACTED]","[REDACTED]"]`,
			`"X-Api-Key":["[REDACTED]"]`,
			`"Authorization":["Bearer [REDACTED]","[REDACTED]"]`,
			`"Accept":["application/json"]`,
			`"Content-Type":["application/json"]`,
			`"password":["[REDACTED]",""]`,
			`"input_tokens":123`,
			`"output_tokens":456`,
			`"token":789`,
			`"token_counts":[10,20]`,
			`"big_id":9007199254740993`,
		} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s missing %s in %s", label, keep, out)
			}
		}
	}

	// Numeric array under "token" key should also be preserved as numbers.
	numTok := []byte(`{"token":[10,20],"input_tokens":123}`)
	gotNumJSON, err := Default().RedactJSON(numTok)
	if err != nil {
		t.Fatalf("RedactJSON(numTok): %v", err)
	}
	if string(gotNumJSON) != string(numTok) {
		t.Errorf("RedactJSON altered numeric token array: got %s want %s", string(gotNumJSON), string(numTok))
	}
	if gotNumStr := Default().Redact(string(numTok)); gotNumStr != string(numTok) {
		t.Errorf("Redact altered numeric token array: got %s want %s", gotNumStr, string(numTok))
	}

	// RedactJSON should be idempotent on already-redacted payloads (including Bearer [REDACTED]).
	again, err := Default().RedactJSON(redJSON)
	if err != nil {
		t.Fatalf("RedactJSON(idempotent): %v", err)
	}
	if string(again) != string(redJSON) {
		t.Errorf("RedactJSON not idempotent: got %s want %s", string(again), string(redJSON))
	}
}
