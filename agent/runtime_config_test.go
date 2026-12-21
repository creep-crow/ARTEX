package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
)

func TestRuntimeConfigDefaults(t *testing.T) {
	t.Parallel()

	rc := runtimeConfig{window: 64000}
	if rc.nonStreaming() {
		t.Fatal("default nonStreaming() = true, want false")
	}
	if got := rc.maxTokens(); got != 0 {
		t.Fatalf("default maxTokens() = %d, want 0", got)
	}
	if got := rc.compactionWindow(); got != 64000 {
		t.Fatalf("default compactionWindow() = %d, want 64000", got)
	}

	var opts agentcore.Options
	rc.applyRuntimeOptions(&opts, t.TempDir(), "default-sess", true)

	if !opts.EnableWebFetch {
		t.Error("EnableWebFetch = false, want true")
	}
	if opts.WebFetchProxy != "" || opts.WebFetchCACert != "" {
		t.Errorf("unexpected proxy defaults: proxy=%q ca=%q", opts.WebFetchProxy, opts.WebFetchCACert)
	}
	if opts.BashEnv != nil {
		t.Errorf("BashEnv = %v, want nil when proxy is unset", opts.BashEnv)
	}
	if opts.EnableWebSearch {
		t.Error("EnableWebSearch = true, want false by default")
	}
	if opts.Compaction == nil || opts.Compaction.ContextWindow != 64000 {
		t.Fatalf("Compaction = %+v, want ContextWindow=64000", opts.Compaction)
	}
	if opts.Compactor != nil {
		t.Errorf("Compactor = %v, want nil when noa is disabled", opts.Compactor)
	}
	if opts.NonStreaming {
		t.Error("NonStreaming = true, want false")
	}
	if opts.MaxTokens != 0 {
		t.Errorf("MaxTokens = %d, want 0", opts.MaxTokens)
	}
}

func TestRuntimeConfigResolverOverrides(t *testing.T) {
	t.Parallel()

	rc := runtimeConfig{window: 32000}
	windowVal := 128000
	nonStreamVal := true
	maxTokVal := 4096

	rc.SetCompactionWindowResolver(func() int { return windowVal })
	rc.SetNonStreaming(func() bool { return nonStreamVal })
	rc.SetMaxTokens(func() int { return maxTokVal })

	var opts agentcore.Options
	rc.applyRuntimeOptions(&opts, t.TempDir(), "override-sess", true)

	if opts.Compaction == nil || opts.Compaction.ContextWindow != 128000 {
		t.Fatalf("Compaction = %+v, want ContextWindow=128000", opts.Compaction)
	}
	if !opts.NonStreaming {
		t.Error("NonStreaming = false, want true")
	}
	if opts.MaxTokens != 4096 {
		t.Errorf("MaxTokens = %d, want 4096", opts.MaxTokens)
	}

	// Resolvers are evaluated per run, so updates take effect without rebuilding.
	windowVal = 96000
	nonStreamVal = false
	maxTokVal = 8192

	var opts2 agentcore.Options
	rc.applyRuntimeOptions(&opts2, t.TempDir(), "override-sess-2", true)
	if opts2.Compaction == nil || opts2.Compaction.ContextWindow != 96000 {
		t.Fatalf("second Compaction = %+v, want ContextWindow=96000", opts2.Compaction)
	}
	if opts2.NonStreaming {
		t.Error("second NonStreaming = true, want false")
	}
	if opts2.MaxTokens != 8192 {
		t.Errorf("second MaxTokens = %d, want 8192", opts2.MaxTokens)
	}
}

func TestRuntimeConfigWebSearchGating(t *testing.T) {
	t.Parallel()

	ws := WebSearchOpts{
		Enabled:         true,
		Backend:         "brave-free",
		BraveKey:        "brave-key",
		TavilyKey:       "tavily-key",
		Proxy:           "socks5://127.0.0.1:1080",
		DeepSeekBaseURL: "https://api.deepseek.com",
		DeepSeekAPIKey:  "ds-key",
		DeepSeekModel:   "deepseek-chat",
	}

	var rc runtimeConfig
	rc.SetWebSearch(ws)

	// Per-call allowWebSearch=false gates EnableWebSearch off while preserving backend config.
	var gated agentcore.Options
	rc.applyRuntimeOptions(&gated, t.TempDir(), "ws-gated", false)
	if gated.EnableWebSearch {
		t.Error("EnableWebSearch = true when allowWebSearch=false, want false")
	}
	if gated.WebSearchBackend != ws.Backend ||
		gated.BraveSearchAPIKey != ws.BraveKey ||
		gated.TavilySearchAPIKey != ws.TavilyKey ||
		gated.DeepSeekSearchBaseURL != ws.DeepSeekBaseURL ||
		gated.DeepSeekSearchAPIKey != ws.DeepSeekAPIKey ||
		gated.DeepSeekSearchModel != ws.DeepSeekModel ||
		gated.WebSearchProxy != ws.Proxy {
		t.Errorf("web search fields not mapped faithfully: %+v", gated)
	}

	// Per-call allowWebSearch=true enables web search when configured on.
	var allowed agentcore.Options
	rc.applyRuntimeOptions(&allowed, t.TempDir(), "ws-allowed", true)
	if !allowed.EnableWebSearch {
		t.Error("EnableWebSearch = false when allowWebSearch=true and ws.Enabled=true, want true")
	}

	// Global ws.Enabled=false keeps EnableWebSearch off even when allowWebSearch=true.
	ws.Enabled = false
	rc.SetWebSearch(ws)
	var disabled agentcore.Options
	rc.applyRuntimeOptions(&disabled, t.TempDir(), "ws-disabled", true)
	if disabled.EnableWebSearch {
		t.Error("EnableWebSearch = true when ws.Enabled=false, want false")
	}
}

func TestRuntimeConfigProxyWiring(t *testing.T) {
	t.Parallel()

	var rc runtimeConfig
	rc.SetProxy("http://127.0.0.1:8788", "/etc/artex/ca.pem")

	var opts agentcore.Options
	rc.applyRuntimeOptions(&opts, t.TempDir(), "proxy-sess", true)

	if opts.WebFetchProxy != "http://127.0.0.1:8788" {
		t.Errorf("WebFetchProxy = %q, want http://127.0.0.1:8788", opts.WebFetchProxy)
	}
	if opts.WebFetchCACert != "/etc/artex/ca.pem" {
		t.Errorf("WebFetchCACert = %q, want /etc/artex/ca.pem", opts.WebFetchCACert)
	}

	hasEnv := func(prefix string) bool {
		for _, kv := range opts.BashEnv {
			if strings.HasPrefix(kv, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=http://127.0.0.1:8788", "HTTPS_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/etc/artex/ca.pem"} {
		if !hasEnv(want) {
			t.Errorf("BashEnv missing %q: %v", want, opts.BashEnv)
		}
	}
}

func TestRuntimeConfigEnableNoaAndFallback(t *testing.T) {
	t.Parallel()

	t.Run("disabled keeps built-in compaction", func(t *testing.T) {
		t.Parallel()
		rc := runtimeConfig{window: 48000}
		rc.SetNoaEnabled(func() bool { return false })

		var opts agentcore.Options
		rc.applyRuntimeOptions(&opts, t.TempDir(), "noa-off", true)

		if opts.Compactor != nil {
			t.Errorf("Compactor = %v when noa is disabled, want nil", opts.Compactor)
		}
		if opts.Compaction == nil || opts.Compaction.ContextWindow != 48000 {
			t.Fatalf("Compaction = %+v when noa is disabled, want ContextWindow=48000", opts.Compaction)
		}
	})

	t.Run("enabled clears built-in compaction and toggling off falls back", func(t *testing.T) {
		t.Parallel()
		enabled := true
		rc := runtimeConfig{window: 64000}
		rc.SetNoaEnabled(func() bool { return enabled })

		workDir := t.TempDir()
		var onOpts agentcore.Options
		rc.applyRuntimeOptions(&onOpts, workDir, "noa-toggle", true)

		if onOpts.Compactor == nil {
			t.Fatal("Compactor = nil when noa is enabled, want non-nil")
		}
		if onOpts.Compaction != nil {
			t.Errorf("Compaction = %+v when noa is enabled, want nil", onOpts.Compaction)
		}
		if onOpts.OnWarn == nil {
			t.Error("OnWarn = nil when noa is enabled, want non-nil warning sink")
		}

		enabled = false
		var offOpts agentcore.Options
		rc.applyRuntimeOptions(&offOpts, workDir, "noa-toggle", true)

		if offOpts.Compactor != nil {
			t.Errorf("Compactor = %v after toggling noa off, want nil", offOpts.Compactor)
		}
		if offOpts.Compaction == nil || offOpts.Compaction.ContextWindow != 64000 {
			t.Fatalf("Compaction = %+v after toggling noa off, want ContextWindow=64000", offOpts.Compaction)
		}
	})
}

func TestConstraintConfig(t *testing.T) {
	t.Parallel()

	var cc constraintConfig
	if !cc.wantConstraints() {
		t.Fatal("default wantConstraints() = false, want true")
	}
	allow := false
	cc.SetConstraintInject(func() bool { return allow })
	if cc.wantConstraints() {
		t.Fatal("wantConstraints() = true when resolver returns false, want false")
	}
	allow = true
	if !cc.wantConstraints() {
		t.Fatal("wantConstraints() = false when resolver flips to true, want true")
	}
}

func TestAgentsEmbedRuntimeAndConstraintConfigSafely(t *testing.T) {
	t.Parallel()

	// Zero-value struct literals must be safe to configure via promoted methods.
	chat := &ChatAgent{}
	main := &MainAgent{}
	planner := &Planner{}
	worker := &Worker{}

	type runtimeConfigurable interface {
		SetProxy(addr, caCert string)
		SetWebSearch(o WebSearchOpts)
		SetNonStreaming(fn func() bool)
		SetMaxTokens(fn func() int)
		SetNoaEnabled(fn func() bool)
		SetCompactionWindowResolver(fn func() int)
	}
	type constraintConfigurable interface {
		SetConstraintInject(fn func() bool)
	}

	for _, a := range []runtimeConfigurable{chat, main, planner, worker} {
		a.SetProxy("http://127.0.0.1:8080", "/tmp/ca.pem")
		a.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})
		a.SetNonStreaming(func() bool { return true })
		a.SetMaxTokens(func() int { return 2048 })
		a.SetNoaEnabled(func() bool { return false })
		a.SetCompactionWindowResolver(func() int { return 50000 })
	}

	// Planner and Worker expose SetConstraintInject; ChatAgent and MainAgent must not.
	var _ constraintConfigurable = planner
	var _ constraintConfigurable = worker
	if _, ok := any(chat).(constraintConfigurable); ok {
		t.Fatal("ChatAgent unexpectedly exposes SetConstraintInject")
	}
	if _, ok := any(main).(constraintConfigurable); ok {
		t.Fatal("MainAgent unexpectedly exposes SetConstraintInject")
	}

	// ChatAgent constructor preserves fixed window compaction when windowFn is unset.
	constructedChat := NewChatAgent(nil, "m", t.TempDir(), nil, 72000)
	if got := constructedChat.compactionWindow(); got != 72000 {
		t.Fatalf("NewChatAgent compactionWindow() = %d, want 72000", got)
	}
}
