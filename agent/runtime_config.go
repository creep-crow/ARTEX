package agent

import "github.com/Autumn-27/norma/agentcore"

// runtimeConfig holds the shared per-agent runtime knobs embedded by ChatAgent,
// MainAgent, Planner, and Worker. Exported Set* methods are promoted onto each
// agent so callers in server/ configure every agent type uniformly.
type runtimeConfig struct {
	window         int           // context window in tokens (for compaction)
	windowFn       func() int    // optional dynamic task-chain minimum
	proxyAddr      string        // recording proxy for WebFetch/Bash (empty = direct)
	proxyCACert    string        // recording proxy's CA cert path (HTTPS verify)
	webSearch      WebSearchOpts // web_search tool backend selection (off by default)
	nonStreamingFn func() bool   // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn   func() bool   // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn    func() int    // resolver: per-reply output cap (nil/0 = send no cap)
}

// SetProxy points WebFetch and Bash at the recording proxy plus the CA cert it
// trusts to verify HTTPS through it (empty addr = direct).
func (r *runtimeConfig) SetProxy(addr, caCert string) { r.proxyAddr, r.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the agent (off by default).
func (r *runtimeConfig) SetWebSearch(o WebSearchOpts) { r.webSearch = o }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (r *runtimeConfig) SetNonStreaming(fn func() bool) { r.nonStreamingFn = fn }

func (r *runtimeConfig) nonStreaming() bool { return r.nonStreamingFn != nil && r.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (r *runtimeConfig) SetMaxTokens(fn func() int) { r.maxTokensFn = fn }

func (r *runtimeConfig) maxTokens() int {
	if r.maxTokensFn == nil {
		return 0
	}
	return r.maxTokensFn()
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (r *runtimeConfig) SetNoaEnabled(fn func() bool) { r.noaEnabledFn = fn }

// SetCompactionWindowResolver wires a dynamic resolver for the compaction context window.
func (r *runtimeConfig) SetCompactionWindowResolver(fn func() int) { r.windowFn = fn }

func (r *runtimeConfig) compactionWindow() int {
	if r.windowFn != nil {
		return r.windowFn()
	}
	return r.window
}

// applyRuntimeOptions populates the shared runtime fields on opts and wires
// experimental noa compaction (which clears opts.Compaction when enabled).
func (r *runtimeConfig) applyRuntimeOptions(opts *agentcore.Options, workDir, noaSession string, allowWebSearch bool) {
	opts.EnableWebFetch = true // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
	opts.WebFetchProxy = r.proxyAddr
	opts.WebFetchCACert = r.proxyCACert
	// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
	// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
	opts.EnableWebSearch = allowWebSearch && r.webSearch.Enabled
	opts.WebSearchBackend = r.webSearch.Backend
	opts.BraveSearchAPIKey = r.webSearch.BraveKey
	opts.TavilySearchAPIKey = r.webSearch.TavilyKey
	opts.DeepSeekSearchBaseURL = r.webSearch.DeepSeekBaseURL
	opts.DeepSeekSearchAPIKey = r.webSearch.DeepSeekAPIKey
	opts.DeepSeekSearchModel = r.webSearch.DeepSeekModel
	opts.WebSearchProxy = r.webSearch.Proxy
	opts.BashEnv = proxyEnv(r.proxyAddr, r.proxyCACert) // Bash 子命令默认走代理+信任 CA
	opts.Compaction = compactionConfig(r.compactionWindow())
	opts.NonStreaming = r.nonStreaming() // 该 profile 选非流式时走 Provider.Complete
	opts.MaxTokens = r.maxTokens()       // 0 = 不发上限,由服务端默认值决定
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	enableNoa(opts, r.noaEnabledFn, workDir, noaSession, noaWarn(noaSession))
}

// constraintConfig holds the task operation constraint injection toggle shared
// exclusively by Planner and Worker.
type constraintConfig struct {
	injectConstraints func() bool // resolver: inject task operation constraints into system prompt? (nil = yes)
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the system prompt. nil = inject (default).
func (c *constraintConfig) SetConstraintInject(fn func() bool) { c.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (c *constraintConfig) wantConstraints() bool {
	return c.injectConstraints == nil || c.injectConstraints()
}
