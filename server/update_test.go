package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/selfupdate"
)

// releaseCache 是保护 GitHub 配额的那一层：未认证的 API 只有 60 次/小时/IP，
// 而顶栏的"有新版本"提示每次整页加载都会查一次。缓存一旦失效，用户多开几个
// 标签页就会把配额耗光，之后真想更新反而查不动。

func newTestCache(fetch func(context.Context, *http.Client) (*selfupdate.Release, error)) *releaseCache {
	return &releaseCache{fetch: fetch}
}

func TestReleaseCacheServesFromCache(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	for range 5 {
		rel, err := c.get(t.Context(), nil, false)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if rel.TagName != "v0.3.8" {
			t.Fatalf("TagName = %q", rel.TagName)
		}
	}
	if calls != 1 {
		t.Errorf("5 次查询只应回源 1 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheForceBypasses(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 用户点「检查更新」必须拿到实时结果，否则刚发布的版本要等缓存过期才看得见。
	if _, err := c.get(t.Context(), nil, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("force 应绕过缓存，期望回源 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheExpiresAfterTTL(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 把落库时间往前拨到刚过期，模拟 TTL 到点。
	c.at = time.Now().Add(-releaseTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("TTL 过期后应重新回源，期望 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheUsesShorterTTLForErrors(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return nil, errors.New("github 不可达")
	})

	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	// 失败结果也要缓存一会儿，否则 GitHub 不可达时每次页面加载都白等一次超时。
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	if calls != 1 {
		t.Errorf("错误应短时缓存，期望回源 1 次，实际 %d 次", calls)
	}

	// 但错误的 TTL 必须明显短于成功的，网络恢复后要能很快自愈。
	if releaseErrTTL >= releaseTTL {
		t.Fatalf("错误 TTL(%v) 必须短于成功 TTL(%v)", releaseErrTTL, releaseTTL)
	}
	c.at = time.Now().Add(-releaseErrTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("期望返回错误")
	}
	if calls != 2 {
		t.Errorf("错误 TTL 过期后应重试，期望 2 次，实际 %d 次", calls)
	}
}

func TestReleaseCacheDoesNotPoisonOnCallerCancel(t *testing.T) {
	good := &selfupdate.Release{TagName: "v0.3.8"}
	c := newTestCache(func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return good, nil
	})
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}

	// 访客关掉标签页会取消请求。那不代表 GitHub 有问题，绝不能把"已取消"
	// 写进缓存——否则接下来 30 分钟内每个访客都会收到一条莫名其妙的错误。
	c.fetch = func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return nil, ctx.Err()
	}
	c.at = time.Now().Add(-releaseTTL - time.Second) // 让缓存过期，逼它回源

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.get(ctx, nil, false); err == nil {
		t.Fatal("调用方已取消时应把错误透传给它")
	}

	// 关键不变量：被取消的那一次不留下任何痕迹——缓存里既没有"已取消"这个错误，
	// 也还保着上一次的好结果。
	if c.err != nil {
		t.Fatalf("取消错误不应写进缓存，得到 %v", c.err)
	}
	if c.rel == nil || c.rel.TagName != "v0.3.8" {
		t.Fatalf("缓存应保留上一次的好结果，得到 %+v", c.rel)
	}

	// 那次取消没换来任何新数据，所以下一个访客理应重新回源——而且能正常拿到结果，
	// 不会被上一次的取消连累。
	c.fetch = func(context.Context, *http.Client) (*selfupdate.Release, error) {
		return good, nil
	}
	rel, err := c.get(t.Context(), nil, false)
	if err != nil {
		t.Fatalf("取消之后的正常请求不应报错: %v", err)
	}
	if rel == nil || rel.TagName != "v0.3.8" {
		t.Fatalf("应拿到正常结果，得到 %+v", rel)
	}
}

func resetUpdateGlobals(t *testing.T) {
	t.Helper()
	origVersion := BuildVersion
	origCache := relCache
	origHub := updHub
	origStage := stageUpdate
	t.Cleanup(func() {
		BuildVersion = origVersion
		relCache = origCache
		updHub = origHub
		stageUpdate = origStage
	})
	updHub = &updateHub{
		cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
		subs: map[chan updateProgress]struct{}{},
	}
}

func TestUpdateHubMonotonicRunIDAndSingleFlight(t *testing.T) {
	h := &updateHub{
		cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
		subs: map[chan updateProgress]struct{}{},
	}

	snap, running := h.snapshot()
	if running || snap.RunID != 0 || snap.Phase != selfupdate.PhaseIdle {
		t.Fatalf("unexpected initial snapshot: %+v running=%v", snap, running)
	}

	run1, ok := h.begin("v0.4.0")
	if !ok || run1 != 1 {
		t.Fatalf("first begin = (%d, %v), want (1, true)", run1, ok)
	}

	// Single-flight: concurrent begin must fail without advancing run_id.
	if dup, ok := h.begin("v0.4.1"); ok || dup != 0 {
		t.Fatalf("concurrent begin = (%d, %v), want (0, false)", dup, ok)
	}

	h.publish(selfupdate.PhaseDownload, 42, "下载中…")
	snap, running = h.snapshot()
	if !running || snap.RunID != 1 || snap.Percent != 42 {
		t.Fatalf("publish snapshot = %+v running=%v, want run_id=1 percent=42", snap, running)
	}

	h.finish(errors.New("network reset"))
	snap, running = h.snapshot()
	if running || snap.RunID != 1 || snap.Phase != selfupdate.PhaseFailed {
		t.Fatalf("failed snapshot = %+v running=%v, want run_id=1 phase=failed", snap, running)
	}

	// Retrying after PhaseFailed assigns a strictly higher run_id.
	run2, ok := h.begin("v0.4.0")
	if !ok || run2 != 2 {
		t.Fatalf("second begin = (%d, %v), want (2, true)", run2, ok)
	}
	snap, running = h.snapshot()
	if !running || snap.RunID != 2 || snap.Phase != selfupdate.PhaseDownload {
		t.Fatalf("retry snapshot = %+v running=%v, want run_id=2 phase=downloading", snap, running)
	}
}

func TestUpdateApplyReturnsRunIDAndConflict(t *testing.T) {
	resetUpdateGlobals(t)
	BuildVersion = "v0.3.8"
	relCache = newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		return &selfupdate.Release{TagName: "v0.4.0"}, nil
	})

	started := make(chan struct{}, 2)
	releaseStage := make(chan error, 2)
	stageUpdate = func(_ context.Context, _ *http.Client, _ *selfupdate.Release, _ string, report selfupdate.Progress) error {
		started <- struct{}{}
		report(selfupdate.PhaseDownload, 25, "下载中…")
		return <-releaseStage
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Server{ctx: ctx, m: &Manager{}}

	// Run 1 starts and returns run_id = 1.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/api/update/apply", nil)
	s.updateApply(rec1, req1)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("first apply status = %d, want 202: %s", rec1.Code, rec1.Body.String())
	}
	var resp1 struct {
		OK     bool   `json:"ok"`
		Target string `json:"target"`
		RunID  uint64 `json:"run_id"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode first apply response: %v", err)
	}
	if !resp1.OK || resp1.Target != "v0.4.0" || resp1.RunID != 1 {
		t.Fatalf("first apply response = %+v, want ok=true target=v0.4.0 run_id=1", resp1)
	}

	<-started

	// Concurrent apply while run 1 is active must still return 409.
	recConflict := httptest.NewRecorder()
	reqConflict := httptest.NewRequest(http.MethodPost, "/api/update/apply", nil)
	s.updateApply(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("concurrent apply status = %d, want 409", recConflict.Code)
	}

	// Finish run 1 with an error so updHub retains PhaseFailed with run_id = 1.
	releaseStage <- errors.New("checksum mismatch")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap, running := updHub.snapshot()
		if !running && snap.Phase == selfupdate.PhaseFailed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Run 2 starts after failure and returns run_id = 2.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/update/apply", nil)
	s.updateApply(rec2, req2)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("second apply status = %d, want 202: %s", rec2.Code, rec2.Body.String())
	}
	var resp2 struct {
		OK     bool   `json:"ok"`
		Target string `json:"target"`
		RunID  uint64 `json:"run_id"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode second apply response: %v", err)
	}
	if !resp2.OK || resp2.Target != "v0.4.0" || resp2.RunID != 2 {
		t.Fatalf("second apply response = %+v, want ok=true target=v0.4.0 run_id=2", resp2)
	}

	<-started
	releaseStage <- errors.New("cleanup")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, running := updHub.snapshot(); !running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpdateStreamIncludesRunIDOnSnapshotAndLiveEvents(t *testing.T) {
	resetUpdateGlobals(t)

	// Simulate an earlier failed attempt (run_id = 1) retained in updHub.cur.
	if run1, ok := updHub.begin("v0.4.0"); !ok || run1 != 1 {
		t.Fatalf("begin run 1 = (%d, %v)", run1, ok)
	}
	updHub.finish(errors.New("old download failure"))

	s := &Server{ctx: t.Context(), m: &Manager{}}
	ts := httptest.NewServer(http.HandlerFunc(s.updateStream))
	defer ts.Close()

	streamCtx, cancelStream := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelStream()

	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	readEvent := func() updateProgress {
		t.Helper()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read SSE line: %v", err)
			}
			line = strings.TrimSpace(line)
			if payload, ok := strings.CutPrefix(line, "data: "); ok {
				var p updateProgress
				if err := json.Unmarshal([]byte(payload), &p); err != nil {
					t.Fatalf("unmarshal SSE payload %q: %v", payload, err)
				}
				return p
			}
		}
	}

	// Initial snapshot carries run_id = 1 (the retained PhaseFailed snapshot).
	initial := readEvent()
	if initial.RunID != 1 || initial.Phase != selfupdate.PhaseFailed {
		t.Fatalf("initial SSE event = %+v, want run_id=1 phase=failed", initial)
	}

	// Start run 2 and publish live progress; stream must carry run_id = 2.
	run2, ok := updHub.begin("v0.4.0")
	if !ok || run2 != 2 {
		t.Fatalf("begin run 2 = (%d, %v)", run2, ok)
	}
	evBegin := readEvent()
	if evBegin.RunID != 2 || evBegin.Phase != selfupdate.PhaseDownload {
		t.Fatalf("begin SSE event = %+v, want run_id=2 phase=downloading", evBegin)
	}

	updHub.publish(selfupdate.PhaseDownload, 60, "下载中 60%")
	evProg := readEvent()
	if evProg.RunID != 2 || evProg.Phase != selfupdate.PhaseDownload || evProg.Percent != 60 {
		t.Fatalf("progress SSE event = %+v, want run_id=2 percent=60", evProg)
	}

	updHub.finish(nil)
	evStaged := readEvent()
	if evStaged.RunID != 2 || evStaged.Phase != selfupdate.PhaseStaged {
		t.Fatalf("staged SSE event = %+v, want run_id=2 phase=staged", evStaged)
	}
}
