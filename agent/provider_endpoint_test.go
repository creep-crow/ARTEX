package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestResolveBaseURLPrecedence(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")

	if got := ResolveBaseURL("openai", ""); got != "https://api.openai.com/v1" {
		t.Fatalf("openai default = %q, want https://api.openai.com/v1", got)
	}
	if got := ResolveBaseURL("openai-responses", ""); got != "https://api.openai.com/v1" {
		t.Fatalf("openai-responses default = %q, want https://api.openai.com/v1", got)
	}
	if got := ResolveBaseURL("anthropic", ""); got != "https://api.anthropic.com" {
		t.Fatalf("anthropic default = %q, want https://api.anthropic.com", got)
	}

	t.Setenv("OPENAI_BASE_URL", "https://gateway.corp.internal/v1/chat/completions/")
	t.Setenv("ANTHROPIC_BASE_URL", "https://anthropic.corp.internal/v1/messages/")

	if got := ResolveBaseURL("openai", ""); got != "https://gateway.corp.internal/v1" {
		t.Fatalf("openai env override = %q, want https://gateway.corp.internal/v1", got)
	}
	if got := ResolveBaseURL("anthropic", ""); got != "https://anthropic.corp.internal" {
		t.Fatalf("anthropic env override = %q, want https://anthropic.corp.internal", got)
	}

	// Explicit profile BaseURL always wins over environment overrides.
	if got := ResolveBaseURL("openai", "https://explicit.example.com/v1/chat/completions"); got != "https://explicit.example.com/v1" {
		t.Fatalf("openai explicit = %q, want https://explicit.example.com/v1", got)
	}
	if got := ResolveBaseURL("openai-responses", "https://explicit.example.com/v1/responses/"); got != "https://explicit.example.com/v1" {
		t.Fatalf("openai-responses explicit = %q, want https://explicit.example.com/v1", got)
	}
	if got := ResolveBaseURL("anthropic", "https://explicit-anth.example.com/anthropic/v1/messages"); got != "https://explicit-anth.example.com/anthropic" {
		t.Fatalf("anthropic explicit = %q, want https://explicit-anth.example.com/anthropic", got)
	}
}

func TestProviderEffectiveBaseURLBlankEnvAndExplicitPrecedence(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")

	var envOpenAIHits, explicitOpenAIHits atomic.Int32
	envOpenAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envOpenAIHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-env","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer envOpenAI.Close()

	explicitOpenAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicitOpenAIHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-explicit","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer explicitOpenAI.Close()

	var envAnthropicHits, explicitAnthropicHits atomic.Int32
	envAnthropic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envAnthropicHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_env","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn"}`))
	}))
	defer envAnthropic.Close()

	explicitAnthropic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicitAnthropicHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_explicit","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn"}`))
	}))
	defer explicitAnthropic.Close()

	t.Setenv("OPENAI_BASE_URL", envOpenAI.URL+"/v1")
	t.Setenv("ANTHROPIC_BASE_URL", envAnthropic.URL)

	// Blank BaseURL routes to OPENAI_BASE_URL.
	cfg := ConfigFrom("openai", "gpt-4o", "", "sk-test", "")
	cfg.Stream = false
	if _, _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("openai blank BaseURL TestConnection failed: %v", err)
	}
	if envOpenAIHits.Load() != 1 || explicitOpenAIHits.Load() != 0 {
		t.Fatalf("openai blank BaseURL hits env=%d explicit=%d, want 1/0", envOpenAIHits.Load(), explicitOpenAIHits.Load())
	}

	// Explicit BaseURL takes precedence over OPENAI_BASE_URL.
	cfg = ConfigFrom("openai", "gpt-4o", explicitOpenAI.URL+"/v1", "sk-test", "")
	cfg.Stream = false
	if _, _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("openai explicit BaseURL TestConnection failed: %v", err)
	}
	if envOpenAIHits.Load() != 1 || explicitOpenAIHits.Load() != 1 {
		t.Fatalf("openai explicit BaseURL hits env=%d explicit=%d, want 1/1", envOpenAIHits.Load(), explicitOpenAIHits.Load())
	}

	// Blank BaseURL routes to ANTHROPIC_BASE_URL.
	cfg = ConfigFrom("anthropic", "claude-sonnet-4-5", "", "sk-ant-test", "")
	cfg.Stream = false
	if _, _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("anthropic blank BaseURL TestConnection failed: %v", err)
	}
	if envAnthropicHits.Load() != 1 || explicitAnthropicHits.Load() != 0 {
		t.Fatalf("anthropic blank BaseURL hits env=%d explicit=%d, want 1/0", envAnthropicHits.Load(), explicitAnthropicHits.Load())
	}

	// Explicit BaseURL takes precedence over ANTHROPIC_BASE_URL.
	cfg = ConfigFrom("anthropic", "claude-sonnet-4-5", explicitAnthropic.URL, "sk-ant-test", "")
	cfg.Stream = false
	if _, _, err := TestConnection(context.Background(), cfg); err != nil {
		t.Fatalf("anthropic explicit BaseURL TestConnection failed: %v", err)
	}
	if envAnthropicHits.Load() != 1 || explicitAnthropicHits.Load() != 1 {
		t.Fatalf("anthropic explicit BaseURL hits env=%d explicit=%d, want 1/1", envAnthropicHits.Load(), explicitAnthropicHits.Load())
	}
}
