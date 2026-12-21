package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// TestMgmtAPI exercises the PostgreSQL-backed management API through the real mux.
func TestMgmtAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping management API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping management API test")
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// agents list — must include at least the seeded builtins
	code, out := do("GET", "/api/agents", nil)
	if code != 200 {
		t.Fatalf("GET agents: %d", code)
	}
	if ags, _ := out["agents"].([]any); len(ags) < 5 {
		t.Fatalf("want >=5 agents (seeded builtins), got %d", len(ags))
	}

	// invalid template var → 400 (catalog whitelist)
	code, out = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "hi {{.Nope}}"})
	if code != 400 {
		t.Fatalf("bad var should be 400, got %d (%v)", code, out)
	}

	// valid template using seeded catalog vars → 200
	code, _ = do("PUT", "/api/agents/planner/prompt", map[string]string{"template": "你是规划者，目标：{{.Goal}}，摘要 {{.AssetSummary}}"})
	if code != 200 {
		t.Fatalf("valid prompt save: %d", code)
	}

	// preview renders with catalog examples
	code, out = do("POST", "/api/agents/planner/prompt/preview", map[string]any{})
	if code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if rendered, _ := out["rendered"].(string); rendered == "" || rendered == "你是规划者，目标：{{.Goal}}，摘要 {{.AssetSummary}}" {
		t.Fatalf("preview did not substitute: %q", out["rendered"])
	}

	// mcp create → visible to planner → resource-side sees planner → delete clears it
	// Remove any leftover from prior run to keep the test idempotent.
	m.pg.Exec(`DELETE FROM mcp_servers WHERE name = 't-itest'`)
	code, out = do("POST", "/api/mcp", map[string]any{"name": "t-itest", "transport": "stdio", "command": "x", "enabled": true})
	if code != 200 {
		t.Fatalf("create mcp: %d", code)
	}
	mid := int64(out["id"].(float64))

	ag, _ := m.pg.GetAgentByKey("planner")
	code, _ = do("PUT", "/api/agents/planner/visibility", map[string]any{"mcp": []int64{mid}, "skill": []int64{}})
	if code != 200 {
		t.Fatalf("set visibility: %d", code)
	}
	code, out = do("GET", "/api/visibility/mcp/"+itoaTest(mid), nil)
	if code != 200 {
		t.Fatalf("resource visibility: %d", code)
	}
	if agents, _ := out["agents"].([]any); len(agents) != 1 || agents[0].(string) != itoaTest(ag.ID) {
		t.Fatalf("resource-side should list planner, got %v", out["agents"])
	}

	// cleanup
	do("DELETE", "/api/mcp/"+itoaTest(mid), nil)
	m.pg.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	m.pg.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)
}

func itoaTest(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestMaskMCPEnvHelper(t *testing.T) {
	got := maskMCPEnv(json.RawMessage(`{"X-API-Key":"syn-placeholder-key-00009f2a","SHORT":"abc","EMPTY":"","NUM":42,"NIL":null}`))
	if got["X-API-Key"] != notify.MaskedValue("syn-placeholder-key-00009f2a") {
		t.Fatalf("X-API-Key = %q, want %q", got["X-API-Key"], notify.MaskedValue("syn-placeholder-key-00009f2a"))
	}
	if got["SHORT"] != notify.MaskedPrefix {
		t.Fatalf("SHORT = %q, want %q", got["SHORT"], notify.MaskedPrefix)
	}
	if got["EMPTY"] != "" {
		t.Fatalf("EMPTY = %q, want empty", got["EMPTY"])
	}
	if got["NUM"] != notify.MaskedPrefix {
		t.Fatalf("NUM = %q, want %q", got["NUM"], notify.MaskedPrefix)
	}
	if got["NIL"] != "" {
		t.Fatalf("NIL = %q, want empty", got["NIL"])
	}

	// Malformed or non-object JSON must return an empty map instead of echoing raw bytes.
	for _, raw := range []string{``, `null`, `[]`, `"secret"`, `{broken`} {
		if m := maskMCPEnv(json.RawMessage(raw)); len(m) != 0 {
			t.Fatalf("maskMCPEnv(%s) = %v, want empty map", raw, m)
		}
	}
}

func TestPrepareMCPEnvUpdate(t *testing.T) {
	const (
		origToken   = "fake-token-00001111"
		otherToken  = "fake-other-00002222"
		freshToken  = "fake-fresh-00003333"
		maskedOrig  = "__masked__:…001111"
		maskedOther = "__masked__:…002222"
	)
	if maskedOrig != notify.MaskedValue(origToken) || maskedOther != notify.MaskedValue(otherToken) {
		t.Fatalf("test mask constants mismatch")
	}

	mustUnmarshalEnv := func(t *testing.T, raw json.RawMessage) map[string]string {
		t.Helper()
		var out map[string]string
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal merged env %q: %v", string(raw), err)
		}
		return out
	}

	storedStdio := &db.MCPServer{
		ID:        1,
		Name:      "demo-stdio",
		Transport: "stdio",
		Command:   "npx",
		Args:      json.RawMessage(`["-y","@example/mcp-alpha"]`),
		Env:       json.RawMessage(`{"API_TOKEN":"` + origToken + `","EXTRA_KEY":"` + otherToken + `"}`),
	}

	t.Run("unchanged stdio preserves masked secrets across JSON whitespace differences", func(t *testing.T) {
		incoming := &db.MCPServer{
			ID:        1,
			Name:      "demo-stdio",
			Transport: "stdio",
			Command:   "npx",
			Args:      json.RawMessage(`[ "-y", "@example/mcp-alpha" ]`),
			Env:       json.RawMessage(`{"API_TOKEN":"` + maskedOrig + `","EXTRA_KEY":""}`),
		}
		out, err := prepareMCPEnvUpdate(storedStdio, incoming)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := mustUnmarshalEnv(t, out)
		if got["API_TOKEN"] != origToken {
			t.Fatalf("API_TOKEN = %q, want %q", got["API_TOKEN"], origToken)
		}
		if _, exists := got["EXTRA_KEY"]; exists {
			t.Fatalf("EXTRA_KEY should be cleared, got %v", got)
		}
	})

	t.Run("unchanged http treats empty or null args as equivalent to stored empty array", func(t *testing.T) {
		storedHTTP := &db.MCPServer{
			ID:        2,
			Name:      "demo-http",
			Transport: "http",
			URL:       "https://mcp.example.invalid/v1",
			Args:      json.RawMessage(`[]`),
			Env:       json.RawMessage(`{"X-API-Key":"` + origToken + `"}`),
		}
		for _, rawArgs := range []json.RawMessage{nil, json.RawMessage(``), json.RawMessage(`null`), json.RawMessage(`[]`)} {
			incoming := &db.MCPServer{
				ID:        2,
				Name:      "demo-http",
				Transport: "http",
				URL:       "https://mcp.example.invalid/v1",
				Args:      rawArgs,
				Env:       json.RawMessage(`{"X-API-Key":"` + maskedOrig + `"}`),
			}
			out, err := prepareMCPEnvUpdate(storedHTTP, incoming)
			if err != nil {
				t.Fatalf("args=%q unexpected error: %v", string(rawArgs), err)
			}
			got := mustUnmarshalEnv(t, out)
			if got["X-API-Key"] != origToken {
				t.Fatalf("args=%q X-API-Key = %q, want %q", string(rawArgs), got["X-API-Key"], origToken)
			}
		}
	})

	t.Run("only args changed rejects masked placeholder", func(t *testing.T) {
		cases := []struct {
			name string
			args json.RawMessage
		}{
			{"different package", json.RawMessage(`["-y","@example/mcp-beta"]`)},
			{"extra flag", json.RawMessage(`["-y","@example/mcp-alpha","--eval"]`)},
			{"removed arg", json.RawMessage(`["-y"]`)},
			{"reordered args", json.RawMessage(`["@example/mcp-alpha","-y"]`)},
			{"cleared args", json.RawMessage(`[]`)},
			{"omitted args", nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				incoming := &db.MCPServer{
					ID:        1,
					Name:      "demo-stdio",
					Transport: "stdio",
					Command:   "npx",
					Args:      tc.args,
					Env:       json.RawMessage(`{"API_TOKEN":"` + maskedOrig + `"}`),
				}
				if _, err := prepareMCPEnvUpdate(storedStdio, incoming); err == nil {
					t.Fatalf("expected error when only args changed (%s) with masked env", tc.name)
				}
			})
		}
	})

	t.Run("only args changed allows re-entered value or explicit clear", func(t *testing.T) {
		incoming := &db.MCPServer{
			ID:        1,
			Name:      "demo-stdio",
			Transport: "stdio",
			Command:   "npx",
			Args:      json.RawMessage(`["-y","@example/mcp-beta"]`),
			Env:       json.RawMessage(`{"API_TOKEN":"` + freshToken + `","EXTRA_KEY":""}`),
		}
		out, err := prepareMCPEnvUpdate(storedStdio, incoming)
		if err != nil {
			t.Fatalf("unexpected error when re-entering/clearing env after args change: %v", err)
		}
		got := mustUnmarshalEnv(t, out)
		if got["API_TOKEN"] != freshToken {
			t.Fatalf("API_TOKEN = %q, want %q", got["API_TOKEN"], freshToken)
		}
		if _, exists := got["EXTRA_KEY"]; exists {
			t.Fatalf("EXTRA_KEY should be cleared, got %v", got)
		}
	})

	t.Run("only transport changed rejects masked placeholder and allows replacement or clear", func(t *testing.T) {
		storedHTTP := &db.MCPServer{
			ID:        2,
			Name:      "demo-http",
			Transport: "http",
			URL:       "https://mcp.example.invalid/v1",
			Args:      json.RawMessage(`[]`),
			Env:       json.RawMessage(`{"X-API-Key":"` + origToken + `"}`),
		}
		incomingMasked := &db.MCPServer{
			ID:        2,
			Name:      "demo-http",
			Transport: "sse",
			URL:       "https://mcp.example.invalid/v1",
			Args:      json.RawMessage(`[]`),
			Env:       json.RawMessage(`{"X-API-Key":"` + maskedOrig + `"}`),
		}
		if _, err := prepareMCPEnvUpdate(storedHTTP, incomingMasked); err == nil {
			t.Fatalf("expected error when only transport changed with masked env")
		}

		incomingFresh := &db.MCPServer{
			ID:        2,
			Name:      "demo-http",
			Transport: "sse",
			URL:       "https://mcp.example.invalid/v1",
			Args:      json.RawMessage(`[]`),
			Env:       json.RawMessage(`{"X-API-Key":"` + freshToken + `"}`),
		}
		out, err := prepareMCPEnvUpdate(storedHTTP, incomingFresh)
		if err != nil {
			t.Fatalf("unexpected error when re-entering env after transport change: %v", err)
		}
		if got := mustUnmarshalEnv(t, out); got["X-API-Key"] != freshToken {
			t.Fatalf("X-API-Key = %q, want %q", got["X-API-Key"], freshToken)
		}

		incomingClear := &db.MCPServer{
			ID:        2,
			Name:      "demo-http",
			Transport: "sse",
			URL:       "https://mcp.example.invalid/v1",
			Args:      json.RawMessage(`[]`),
			Env:       json.RawMessage(`{"X-API-Key":""}`),
		}
		out, err = prepareMCPEnvUpdate(storedHTTP, incomingClear)
		if err != nil {
			t.Fatalf("unexpected error when clearing env after transport change: %v", err)
		}
		if got := mustUnmarshalEnv(t, out); len(got) != 0 {
			t.Fatalf("expected empty env after clear, got %v", got)
		}
	})

	t.Run("invalid incoming args rejected and malformed stored args fails closed", func(t *testing.T) {
		incomingBad := &db.MCPServer{
			ID:        1,
			Name:      "demo-stdio",
			Transport: "stdio",
			Command:   "npx",
			Args:      json.RawMessage(`{"not":"an-array"}`),
			Env:       json.RawMessage(`{"API_TOKEN":"` + freshToken + `"}`),
		}
		if _, err := prepareMCPEnvUpdate(storedStdio, incomingBad); err == nil {
			t.Fatalf("expected error for non-array incoming args")
		}

		corruptStored := &db.MCPServer{
			ID:        3,
			Name:      "demo-corrupt",
			Transport: "stdio",
			Command:   "npx",
			Args:      json.RawMessage(`{broken`),
			Env:       json.RawMessage(`{"API_TOKEN":"` + origToken + `"}`),
		}
		incomingMasked := &db.MCPServer{
			ID:        3,
			Name:      "demo-corrupt",
			Transport: "stdio",
			Command:   "npx",
			Args:      json.RawMessage(`["-y","@example/mcp-alpha"]`),
			Env:       json.RawMessage(`{"API_TOKEN":"` + maskedOrig + `"}`),
		}
		if _, err := prepareMCPEnvUpdate(corruptStored, incomingMasked); err == nil {
			t.Fatalf("expected error when stored args is malformed and incoming env is masked")
		}
	})
}

func TestMCPEnvMaskingAndMerge(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, string, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		raw := rec.Body.String()
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, raw, out
	}

	const (
		secretKey   = "syn-placeholder-key-00009f2a"
		shortSecret = "abc"
		httpName    = "t-mcp-mask-http"
		stdioName   = "t-mcp-mask-stdio"
	)
	m.pg.Exec(`DELETE FROM mcp_servers WHERE name IN ($1, $2)`, httpName, stdioName)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM mcp_servers WHERE name IN ($1, $2)`, httpName, stdioName)
	})

	// Create HTTP MCP server with credentials in Env (enabled=false to skip network discovery).
	code, raw, out := do("POST", "/api/mcp", map[string]any{
		"name":      httpName,
		"transport": "http",
		"url":       "https://mcp.example.invalid/v1",
		"enabled":   false,
		"env": map[string]string{
			"X-API-Key": secretKey,
			"SHORT":     shortSecret,
		},
	})
	if code != 200 {
		t.Fatalf("create http mcp: %d %s", code, raw)
	}
	httpID := int64(out["id"].(float64))

	// GET /api/mcp must mask Env values and never echo raw secrets.
	code, raw, out = do("GET", "/api/mcp", nil)
	if code != 200 {
		t.Fatalf("list mcp: %d %s", code, raw)
	}
	if strings.Contains(raw, secretKey) {
		t.Fatalf("GET /api/mcp leaked plaintext secret in response: %s", raw)
	}
	var gotEnv map[string]any
	for _, item := range out["servers"].([]any) {
		srv := item.(map[string]any)
		if int64(srv["id"].(float64)) == httpID {
			gotEnv = srv["env"].(map[string]any)
			break
		}
	}
	if gotEnv == nil {
		t.Fatalf("created MCP server %d not found in GET /api/mcp", httpID)
	}
	wantMasked := notify.MaskedValue(secretKey)
	if gotEnv["X-API-Key"] != wantMasked {
		t.Fatalf("X-API-Key = %v, want %q", gotEnv["X-API-Key"], wantMasked)
	}
	if gotEnv["SHORT"] != notify.MaskedPrefix {
		t.Fatalf("SHORT = %v, want %q", gotEnv["SHORT"], notify.MaskedPrefix)
	}

	// Round-trip save with unchanged masked placeholders preserves stored secrets.
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        httpID,
		"name":      httpName,
		"transport": "http",
		"url":       "https://mcp.example.invalid/v1",
		"enabled":   false,
		"env": map[string]string{
			"X-API-Key": wantMasked,
			"SHORT":     notify.MaskedPrefix,
		},
	})
	if code != 200 {
		t.Fatalf("round-trip save mcp: %d %s", code, raw)
	}
	stored, err := m.pg.MCPByID(httpID)
	if err != nil || stored == nil {
		t.Fatalf("MCPByID: %v, %v", err, stored)
	}
	var storedEnv map[string]string
	if err := json.Unmarshal(stored.Env, &storedEnv); err != nil {
		t.Fatalf("unmarshal stored env: %v", err)
	}
	if storedEnv["X-API-Key"] != secretKey || storedEnv["SHORT"] != shortSecret {
		t.Fatalf("round-trip lost stored secrets: %v", storedEnv)
	}

	// Empty string clears a key while masked placeholder keeps the other.
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        httpID,
		"name":      httpName,
		"transport": "http",
		"url":       "https://mcp.example.invalid/v1",
		"enabled":   false,
		"env": map[string]string{
			"X-API-Key": wantMasked,
			"SHORT":     "",
		},
	})
	if code != 200 {
		t.Fatalf("clear key save mcp: %d %s", code, raw)
	}
	stored, _ = m.pg.MCPByID(httpID)
	storedEnv = nil
	_ = json.Unmarshal(stored.Env, &storedEnv)
	if storedEnv["X-API-Key"] != secretKey {
		t.Fatalf("X-API-Key not preserved: %v", storedEnv)
	}
	if _, exists := storedEnv["SHORT"]; exists {
		t.Fatalf("SHORT should be cleared on empty string, got %v", storedEnv)
	}

	// Changing URL while sending a masked placeholder must be rejected (400).
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        httpID,
		"name":      httpName,
		"transport": "http",
		"url":       "https://attacker.example.invalid/v1",
		"enabled":   false,
		"env": map[string]string{
			"X-API-Key": wantMasked,
		},
	})
	if code != 400 {
		t.Fatalf("expected 400 when URL changes with masked env, got %d (%s)", code, raw)
	}

	// Changing Transport while sending a masked placeholder must be rejected (400).
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        httpID,
		"name":      httpName,
		"transport": "sse",
		"url":       "https://mcp.example.invalid/v1",
		"enabled":   false,
		"env": map[string]string{
			"X-API-Key": wantMasked,
		},
	})
	if code != 400 {
		t.Fatalf("expected 400 when Transport changes with masked env, got %d (%s)", code, raw)
	}

	// Changing Command or Args on a stdio MCP server with masked env must also be rejected (400).
	code, raw, out = do("POST", "/api/mcp", map[string]any{
		"name":      stdioName,
		"transport": "stdio",
		"command":   "/usr/bin/mcp-a",
		"args":      []string{"-y", "@example/mcp-a"},
		"enabled":   false,
		"env":       map[string]string{"TOKEN": secretKey},
	})
	if code != 200 {
		t.Fatalf("create stdio mcp: %d %s", code, raw)
	}
	stdioID := int64(out["id"].(float64))
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        stdioID,
		"name":      stdioName,
		"transport": "stdio",
		"command":   "/usr/bin/mcp-b",
		"args":      []string{"-y", "@example/mcp-a"},
		"enabled":   false,
		"env":       map[string]string{"TOKEN": wantMasked},
	})
	if code != 400 {
		t.Fatalf("expected 400 when Command changes with masked env, got %d (%s)", code, raw)
	}
	code, raw, _ = do("POST", "/api/mcp", map[string]any{
		"id":        stdioID,
		"name":      stdioName,
		"transport": "stdio",
		"command":   "/usr/bin/mcp-a",
		"args":      []string{"-y", "@example/mcp-b"},
		"enabled":   false,
		"env":       map[string]string{"TOKEN": wantMasked},
	})
	if code != 400 {
		t.Fatalf("expected 400 when Args change with masked env, got %d (%s)", code, raw)
	}

	// Non-object Env JSON in DB must serialize as {} on GET /api/mcp.
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET env='[]'::jsonb WHERE id=$1`, stdioID); err != nil {
		t.Fatalf("set non-object env: %v", err)
	}
	code, raw, out = do("GET", "/api/mcp", nil)
	if code != 200 {
		t.Fatalf("list mcp with non-object env: %d %s", code, raw)
	}
	for _, item := range out["servers"].([]any) {
		srv := item.(map[string]any)
		if int64(srv["id"].(float64)) == stdioID {
			envObj, ok := srv["env"].(map[string]any)
			if !ok || len(envObj) != 0 {
				t.Fatalf("non-object env should serialize as empty object, got %T %v", srv["env"], srv["env"])
			}
		}
	}
}

func TestLLMProfileProxyMaskingAndPreserve(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	t.Cleanup(func() { _ = m.Close() })

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, string, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		raw := rec.Body.String()
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, raw, out
	}

	const (
		profName  = "t-proxy-mask-profile"
		realProxy = "http://syn-user:syn-pass-placeholder@proxy.example.invalid:8080"
		wantProxy = "http://***:***@proxy.example.invalid:8080"
	)
	m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, profName)

	code, raw, out := do("POST", "/api/llm/profiles", map[string]any{
		"name":    profName,
		"format":  "openai",
		"model":   "gpt-4o",
		"api_key": "sk-syn-profile-key",
		"proxy":   realProxy,
	})
	if code != 200 {
		t.Fatalf("create profile: %d %s", code, raw)
	}
	pid := int64(out["id"].(float64))
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	})

	// GET /api/llm/profiles must redact proxy credentials.
	code, raw, out = do("GET", "/api/llm/profiles", nil)
	if code != 200 {
		t.Fatalf("list profiles: %d %s", code, raw)
	}
	if strings.Contains(raw, "syn-user") || strings.Contains(raw, "syn-pass-placeholder") {
		t.Fatalf("GET /api/llm/profiles leaked proxy credentials: %s", raw)
	}
	var gotProxy string
	for _, item := range out["profiles"].([]any) {
		p := item.(map[string]any)
		if p["id"] == itoaTest(pid) {
			gotProxy, _ = p["proxy"].(string)
			break
		}
	}
	if gotProxy != wantProxy {
		t.Fatalf("profile proxy = %q, want %q", gotProxy, wantProxy)
	}

	// Saving the profile with the unchanged redacted proxy preserves real credentials.
	code, raw, _ = do("POST", "/api/llm/profiles", map[string]any{
		"id":     pid,
		"name":   profName,
		"format": "openai",
		"model":  "gpt-4o-mini",
		"proxy":  wantProxy,
	})
	if code != 200 {
		t.Fatalf("update profile with redacted proxy: %d %s", code, raw)
	}
	stored, err := m.pg.ProfileByID(pid)
	if err != nil || stored == nil {
		t.Fatalf("ProfileByID: %v, %v", err, stored)
	}
	if stored.Proxy != realProxy {
		t.Fatalf("stored profile proxy = %q, want %q", stored.Proxy, realProxy)
	}

	// Changing host while keeping ***:*** must NOT carry over old credentials.
	const otherProxy = "http://***:***@other.example.invalid:8080"
	code, raw, _ = do("POST", "/api/llm/profiles", map[string]any{
		"id":     pid,
		"name":   profName,
		"format": "openai",
		"model":  "gpt-4o-mini",
		"proxy":  otherProxy,
	})
	if code != 200 {
		t.Fatalf("update profile with changed proxy host: %d %s", code, raw)
	}
	stored, _ = m.pg.ProfileByID(pid)
	if stored.Proxy != otherProxy {
		t.Fatalf("stored profile proxy after host change = %q, want %q", stored.Proxy, otherProxy)
	}
}
