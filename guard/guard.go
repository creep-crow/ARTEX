// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"log"
	"log/slog"
	"maps"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	ID      int64  `json:"id,omitempty"`
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// AuditStore persists Guard audit entries and Observer/G5 failure-attribution
// counters. Implementations are optional; when nil, Guard operates purely in RAM.
type AuditStore interface {
	AppendAudit(entry AuditEntry) (int64, error)
	IncrementAttribution(class string) error
	ListAudit(limit int, beforeID int64) ([]AuditEntry, bool, error)
	LoadAttributions() (map[string]int, error)
}

// Options configures a Guard instance.
type Options struct {
	Interceptor   *intercept.Interceptor
	Store         AuditStore
	MaxCommandLen int   // <=0 defaults to DefaultMaxCommandLen
	RedactSecrets *bool // nil defaults to true
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu            sync.Mutex
	audit         []AuditEntry
	attrib        map[string]int // failure attribution counts (Observer / G5)
	reg           *hook.Registry
	interceptor   *intercept.Interceptor // optional; nil disables user-configured rules
	store         AuditStore             // optional; nil keeps audit/attrib purely in memory
	maxCommandLen int
	redactSecrets bool
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return NewWithOptions(Options{}) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard {
	return NewWithOptions(Options{Interceptor: ic})
}

// NewWithOptions creates a Guard with optional interceptor, persistent audit
// store, command length bound, and secret-redaction controls.
func NewWithOptions(opts Options) *Guard {
	maxLen := opts.MaxCommandLen
	if maxLen <= 0 {
		maxLen = DefaultMaxCommandLen
	}
	redact := true
	if opts.RedactSecrets != nil {
		redact = *opts.RedactSecrets
	}
	g := &Guard{
		attrib:        map[string]int{},
		interceptor:   opts.Interceptor,
		store:         opts.Store,
		maxCommandLen: maxLen,
		redactSecrets: redact,
	}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		if err := g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied"); err != nil {
			slog.Error("intercept deny audit log persistence failed",
				"tool", ev.ToolName,
				"rule_id", dec.RuleID,
				"conv_id", intercept.ConvIDFromContext(ctx),
				"err", err,
			)
		}
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		// Fail closed: block execution if the audit row cannot be persisted.
		if err := g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed"); err != nil {
			slog.Error("intercept allow blocked due to audit log persistence failure",
				"tool", ev.ToolName,
				"rule_id", dec.RuleID,
				"conv_id", intercept.ConvIDFromContext(ctx),
				"err", err,
			)
			return g.block(ev.ToolName, systemBlockMessage("审批审计日志写入失败，为保障安全管控已阻止执行"), "")
		}
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	if g.store != nil {
		if err := g.store.IncrementAttribution(class); err != nil {
			log.Printf("[guard] persist attribution failed (class=%s): %v", class, err)
		}
	}
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
// When a persistent AuditStore is attached, persisted counts are preferred so
// totals survive restarts; on store read error, it logs a warning and falls
// back to in-memory counts.
func (g *Guard) Attributions() map[string]int {
	if g.store != nil {
		if stored, err := g.store.LoadAttributions(); err == nil {
			if stored == nil {
				return map[string]int{}
			}
			return stored
		} else {
			log.Printf("[guard] load attributions failed, falling back to memory: %v", err)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	maps.Copy(out, g.attrib)
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	entry := AuditEntry{
		TS:      time.Now().Unix(),
		Tool:    tool,
		Action:  action,
		Reason:  reason,
		Command: SanitizeCommand(cmd, g.maxCommandLen, g.redactSecrets),
	}
	if g.store != nil {
		id, err := g.store.AppendAudit(entry)
		if err != nil {
			log.Printf("[guard] persist audit entry failed (tool=%s action=%s): %v", tool, action, err)
		} else {
			entry.ID = id
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, entry)
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	if g.store != nil {
		if entries, _, err := g.store.ListAudit(2000, 0); err == nil {
			if entries == nil {
				return []AuditEntry{}
			}
			return entries
		} else {
			log.Printf("[guard] load audit entries failed, falling back to memory: %v", err)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

// AuditPage returns up to limit audit entries in chronological order
// (oldest-first), optionally strictly older than beforeID. hasMore reports
// whether older entries exist before the returned page.
func (g *Guard) AuditPage(limit int, beforeID int64) ([]AuditEntry, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	if g.store != nil {
		entries, hasMore, err := g.store.ListAudit(limit, beforeID)
		if err != nil {
			return nil, false, err
		}
		if entries == nil {
			entries = []AuditEntry{}
		}
		return entries, hasMore, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	filtered := g.audit
	if beforeID > 0 {
		var older []AuditEntry
		for _, e := range g.audit {
			if e.ID > 0 && e.ID < beforeID {
				older = append(older, e)
			}
		}
		filtered = older
	}
	hasMore := false
	if len(filtered) > limit {
		hasMore = true
		filtered = filtered[len(filtered)-limit:]
	}
	out := make([]AuditEntry, len(filtered))
	copy(out, filtered)
	return out, hasMore, nil
}
