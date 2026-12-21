package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5/pgconn"
)

type logCaptureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *logCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *logCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *logCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *logCaptureHandler) countLevel(level slog.Level) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.Level == level {
			n++
		}
	}
	return n
}

func (h *logCaptureHandler) messages() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.records))
	for _, r := range h.records {
		out = append(out, r.Message)
	}
	return out
}

type fakeInterceptStore struct {
	mu       sync.Mutex
	settings map[string]string

	createDecidedFn    func(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audits ...*db.InterceptAudit) (int64, error)
	createPendingFn    func(ruleID, convID int64, taskID, agentName, toolName string, input []byte, reason string, audits ...*db.InterceptAudit) (int64, error)
	resolveCtxFn       func(ctx context.Context, id int64, status, action, reason string) (bool, error)
	completeCtxFn      func(ctx context.Context, id int64, runID, toolUseID, status, output string, truncated bool) error
	decidedAttempts    int
	resolveCtxCalled   bool
	lastResolutionType string
	completeCalled     bool
}

func newFakeStore() *fakeInterceptStore {
	return &fakeInterceptStore{settings: map[string]string{}}
}

func (f *fakeInterceptStore) ListInterceptRules() ([]db.InterceptRule, error) { return nil, nil }
func (f *fakeInterceptStore) GetSetting(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.settings[key]
	return v, ok, nil
}
func (f *fakeInterceptStore) SetSetting(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings[key] = value
	return nil
}
func (f *fakeInterceptStore) GetBool(key string, def bool) bool {
	v, ok, _ := f.GetSetting(key)
	if !ok {
		return def
	}
	return v == "true"
}
func (f *fakeInterceptStore) SetBool(key string, val bool) error {
	if val {
		return f.SetSetting(key, "true")
	}
	return f.SetSetting(key, "false")
}
func (f *fakeInterceptStore) CreateDecidedIntercept(ruleID, convID int64, taskID, agentName, toolName string, input []byte, status, reason string, audits ...*db.InterceptAudit) (int64, error) {
	f.mu.Lock()
	f.decidedAttempts++
	fn := f.createDecidedFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ruleID, convID, taskID, agentName, toolName, input, status, reason, audits...)
	}
	return 1, nil
}
func (f *fakeInterceptStore) CreateInterceptPending(ruleID, convID int64, taskID, agentName, toolName string, input []byte, reason string, audits ...*db.InterceptAudit) (int64, error) {
	if f.createPendingFn != nil {
		return f.createPendingFn(ruleID, convID, taskID, agentName, toolName, input, reason, audits...)
	}
	return 5001, nil
}
func (f *fakeInterceptStore) GetInterceptDetail(int64) (*db.InterceptDetail, error) { return nil, nil }
func (f *fakeInterceptStore) AppendConvActivity(int64, db.Activity) (int64, error)  { return 1, nil }
func (f *fakeInterceptStore) ResolveIntercept(id int64, status, action, reason string) (bool, error) {
	return f.ResolveInterceptContext(context.Background(), id, status, action, reason)
}
func (f *fakeInterceptStore) ResolveInterceptWithActor(id int64, status, action, reason string, _ db.InterceptDecisionActor) (bool, error) {
	return f.ResolveInterceptContext(context.Background(), id, status, action, reason)
}
func (f *fakeInterceptStore) ResolveInterceptContext(ctx context.Context, id int64, status, action, reason string) (bool, error) {
	f.mu.Lock()
	f.resolveCtxCalled = true
	fn := f.resolveCtxFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, id, status, action, reason)
	}
	return true, nil
}
func (f *fakeInterceptStore) ResolveInterceptAudit(id int64, status, action, reason, resolutionType, decidedBy, rationale string) (bool, error) {
	return f.ResolveInterceptAuditContext(context.Background(), id, status, action, reason, resolutionType, decidedBy, rationale)
}
func (f *fakeInterceptStore) ResolveInterceptAuditContext(ctx context.Context, id int64, status, action, reason, resolutionType, _, _ string) (bool, error) {
	f.mu.Lock()
	f.lastResolutionType = resolutionType
	f.mu.Unlock()
	return f.ResolveInterceptContext(ctx, id, status, action, reason)
}
func (f *fakeInterceptStore) CompleteIntercept(id int64, runID, toolUseID, status, output string, truncated bool) error {
	return f.CompleteInterceptContext(context.Background(), id, runID, toolUseID, status, output, truncated)
}
func (f *fakeInterceptStore) CompleteInterceptContext(ctx context.Context, id int64, runID, toolUseID, status, output string, truncated bool) error {
	f.mu.Lock()
	f.completeCalled = true
	fn := f.completeCtxFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, id, runID, toolUseID, status, output, truncated)
	}
	return nil
}

func TestLogBoundedRetriesAndStructuredError(t *testing.T) {
	t.Run("retries transient error and succeeds", func(t *testing.T) {
		store := newFakeStore()
		logs := &logCaptureHandler{}
		store.createDecidedFn = func(int64, int64, string, string, string, []byte, string, string, ...*db.InterceptAudit) (int64, error) {
			if store.decidedAttempts < 3 {
				return 0, errors.New("connection reset by peer")
			}
			return 42, nil
		}
		ic := newWithStore(store)
		ic.logger = slog.New(logs)
		ic.logRetryDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

		err := ic.Log(context.Background(), 9001, Decision{Action: "allow", RuleID: 301}, "Bash", []byte(`{"command":"ls"}`), "allowed")
		if err != nil {
			t.Fatalf("expected retry to succeed, got %v", err)
		}
		if store.decidedAttempts != 3 {
			t.Fatalf("expected 3 attempts, got %d", store.decidedAttempts)
		}
		if logs.countLevel(slog.LevelError) != 0 {
			t.Fatalf("expected no error logs on eventual success, got %v", logs.messages())
		}
	})

	t.Run("returns error and emits structured log after bounded retries", func(t *testing.T) {
		store := newFakeStore()
		logs := &logCaptureHandler{}
		wantErr := errors.New("postgres unavailable")
		store.createDecidedFn = func(int64, int64, string, string, string, []byte, string, string, ...*db.InterceptAudit) (int64, error) {
			return 0, wantErr
		}
		ic := newWithStore(store)
		ic.logger = slog.New(logs)
		ic.logRetryDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

		start := time.Now()
		err := ic.Log(context.Background(), 9001, Decision{Action: "allow", RuleID: 301}, "Bash", []byte(`{"command":"ls"}`), "allowed")
		elapsed := time.Since(start)
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected %v, got %v", wantErr, err)
		}
		if store.decidedAttempts != 3 {
			t.Fatalf("expected 3 attempts, got %d", store.decidedAttempts)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("retries exceeded bounded window: %v", elapsed)
		}
		if logs.countLevel(slog.LevelError) != 1 {
			t.Fatalf("expected 1 structured error log, got %d (%v)", logs.countLevel(slog.LevelError), logs.messages())
		}
	})

	t.Run("does not retry non-transient pg constraint errors", func(t *testing.T) {
		store := newFakeStore()
		logs := &logCaptureHandler{}
		pgErr := &pgconn.PgError{Code: "23503", Message: "foreign key violation"}
		store.createDecidedFn = func(int64, int64, string, string, string, []byte, string, string, ...*db.InterceptAudit) (int64, error) {
			return 0, pgErr
		}
		ic := newWithStore(store)
		ic.logger = slog.New(logs)
		ic.logRetryDelays = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond}

		err := ic.Log(context.Background(), 9001, Decision{Action: "allow", RuleID: 301}, "Bash", []byte(`{}`), "allowed")
		if !errors.Is(err, pgErr) {
			t.Fatalf("expected pgErr, got %v", err)
		}
		if store.decidedAttempts != 1 {
			t.Fatalf("expected 1 attempt for non-transient PG error, got %d", store.decidedAttempts)
		}
		if logs.countLevel(slog.LevelError) != 1 {
			t.Fatalf("expected 1 structured error log, got %d", logs.countLevel(slog.LevelError))
		}
	})
}

func TestHandleAskCancelDetachedContextAndErrorLogging(t *testing.T) {
	t.Run("uses detached bounded context on cancellation", func(t *testing.T) {
		store := newFakeStore()
		logs := &logCaptureHandler{}
		var resolveStatus, resolveAction string
		var resolveCtxErr, completeCtxErr error
		var resolveHasDeadline, completeHasDeadline bool

		store.resolveCtxFn = func(ctx context.Context, _ int64, status, action, _ string) (bool, error) {
			resolveStatus = status
			resolveAction = action
			resolveCtxErr = ctx.Err()
			_, resolveHasDeadline = ctx.Deadline()
			return true, nil
		}
		store.completeCtxFn = func(ctx context.Context, _ int64, _, _, _, _ string, _ bool) error {
			completeCtxErr = ctx.Err()
			_, completeHasDeadline = ctx.Deadline()
			return nil
		}

		ic := newWithStore(store)
		ic.logger = slog.New(logs)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		allowed := ic.HandleAsk(ctx, 0, Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 60}, "Bash", []byte(`{"command":"id"}`))
		if allowed {
			t.Fatal("expected cancelled HandleAsk to return false")
		}
		if !store.resolveCtxCalled || !store.completeCalled {
			t.Fatalf("expected both resolve and complete to run on cancel: resolve=%t complete=%t", store.resolveCtxCalled, store.completeCalled)
		}
		if resolveStatus != "denied" || resolveAction != "deny" || store.lastResolutionType != db.ResolutionCanceled {
			t.Fatalf("expected denied/deny/canceled resolution, got %s/%s/%s", resolveStatus, resolveAction, store.lastResolutionType)
		}
		if resolveCtxErr != nil || completeCtxErr != nil {
			t.Fatalf("expected detached non-cancelled context, got resolve=%v complete=%v", resolveCtxErr, completeCtxErr)
		}
		if !resolveHasDeadline || !completeHasDeadline {
			t.Fatalf("expected bounded deadline on detached context: resolve=%t complete=%t", resolveHasDeadline, completeHasDeadline)
		}
		if logs.countLevel(slog.LevelError) != 0 {
			t.Fatalf("unexpected error logs: %v", logs.messages())
		}
	})

	t.Run("logs resolve and complete errors on cancellation", func(t *testing.T) {
		store := newFakeStore()
		logs := &logCaptureHandler{}
		store.resolveCtxFn = func(context.Context, int64, string, string, string) (bool, error) {
			return false, errors.New("resolve write failed")
		}
		store.completeCtxFn = func(context.Context, int64, string, string, string, string, bool) error {
			return errors.New("complete write failed")
		}

		ic := newWithStore(store)
		ic.logger = slog.New(logs)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		allowed := ic.HandleAsk(ctx, 0, Decision{Action: "ask", TimeoutEnabled: false}, "Bash", []byte(`{"command":"id"}`))
		if allowed {
			t.Fatal("expected cancelled HandleAsk to return false")
		}
		if logs.countLevel(slog.LevelError) != 2 {
			t.Fatalf("expected 2 structured error logs (resolve + complete), got %d (%v)", logs.countLevel(slog.LevelError), logs.messages())
		}
	})
}

func TestJudgeDefaultFailActionAndFailureLogging(t *testing.T) {
	store := newFakeStore()
	logs := &logCaptureHandler{}
	ic := newWithStore(store)
	ic.logger = slog.New(logs)

	// Fresh installation without llm_judge_fail_action setting must default to safe non-allow ("ask").
	cfg := ic.GetJudgeConfig()
	if cfg.FailAction != "ask" {
		t.Fatalf("expected default FailAction 'ask', got %q", cfg.FailAction)
	}

	// Enable judge and test reviewer failure falls back to "ask" and emits structured error log.
	_ = store.SetBool(settingJudgeEnabled, true)
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, errors.New("model timeout")
	})
	dec, judged := ic.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
	if !judged || dec.Action != "ask" || !dec.ModelFallback {
		t.Fatalf("expected fallback ask decision, got judged=%t dec=%+v", judged, dec)
	}
	if logs.countLevel(slog.LevelError) != 1 {
		t.Fatalf("expected structured error log on reviewer failure, got %d", logs.countLevel(slog.LevelError))
	}

	// Invalid verdict action also falls back to "ask" and logs a structured error.
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "invalid_verdict"}, nil
	})
	dec, judged = ic.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
	if !judged || dec.Action != "ask" || !dec.ModelFallback {
		t.Fatalf("expected fallback ask on invalid verdict, got judged=%t dec=%+v", judged, dec)
	}
	if logs.countLevel(slog.LevelError) != 2 {
		t.Fatalf("expected second structured error log on invalid verdict, got %d", logs.countLevel(slog.LevelError))
	}

	// Explicit operator override in settings must be respected.
	cfg.FailAction = "deny"
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().FailAction; got != "deny" {
		t.Fatalf("expected operator override 'deny', got %q", got)
	}
	cfg.FailAction = "allow"
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := ic.GetJudgeConfig().FailAction; got != "allow" {
		t.Fatalf("expected operator override 'allow', got %q", got)
	}
}
