package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeLogEntry struct {
	ID    int64
	Level string
	Tag   string
	Text  string
}

type fakeLogDB struct {
	mu          sync.Mutex
	recent      []*db.DBLog
	inserted    []fakeLogEntry
	nextID      int64
	insertHook  func(level, tag, text string, call int) error
	insertCalls atomic.Int64
}

func (f *fakeLogDB) RecentLogs(limit int) ([]*db.DBLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*db.DBLog, len(f.recent))
	copy(out, f.recent)
	return out, nil
}

func (f *fakeLogDB) InsertLog(level, tag, text string) (int64, error) {
	call := int(f.insertCalls.Add(1))
	if f.insertHook != nil {
		if err := f.insertHook(level, tag, text, call); err != nil {
			return 0, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := f.nextID
	f.inserted = append(f.inserted, fakeLogEntry{
		ID:    id,
		Level: level,
		Tag:   tag,
		Text:  text,
	})
	return id, nil
}

func (f *fakeLogDB) snapshotInserted() []fakeLogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeLogEntry, len(f.inserted))
	copy(out, f.inserted)
	return out
}

func newTestLogSink(cap int, out io.Writer) *logSinkT {
	if out == nil {
		out = io.Discard
	}
	return &logSinkT{
		cap:    cap,
		subs:   map[chan LogLine]struct{}{},
		out:    out,
		errOut: io.Discard,
	}
}

func newTestDBLogSink(stderr io.Writer) *logSinkT {
	return &logSinkT{
		cap:          3000,
		subs:         map[chan LogLine]struct{}{},
		out:          io.Discard,
		errOut:       stderr,
		retryBackoff: time.Millisecond,
	}
}

func TestLogSink_PreSetDBStartupPersistence(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)

	// Emit startup logs before SetDB is called.
	_, _ = sink.Write([]byte("2026/01/01 00:00:01 [config] startup line 1\n"))
	_, _ = sink.Write([]byte("2026/01/01 00:00:02 [pg] startup line 2\n"))

	now := time.Now().UTC()
	mockDB := &fakeLogDB{
		nextID: 100,
		recent: []*db.DBLog{
			{ID: 10, CreatedAt: now.Add(-2 * time.Minute), Level: "info", Tag: "boot", Text: "[boot] previous run 1"},
			{ID: 11, CreatedAt: now.Add(-1 * time.Minute), Level: "info", Tag: "boot", Text: "[boot] previous run 2"},
		},
	}

	sink.setDB(context.Background(), mockDB)
	_, _ = sink.Write([]byte("2026/01/01 00:00:03 [engine] post-db line 3\n"))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	inserted := mockDB.snapshotInserted()
	want := []string{
		"[config] startup line 1",
		"[pg] startup line 2",
		"[engine] post-db line 3",
	}
	if len(inserted) != len(want) {
		t.Fatalf("inserted %d rows, want %d: %+v", len(inserted), len(want), inserted)
	}
	for i, w := range want {
		if inserted[i].Text != w {
			t.Errorf("inserted[%d].Text = %q, want %q", i, inserted[i].Text, w)
		}
	}

	// Verify DBID was stamped back onto startup and post-DB entries in ring.
	lines, _ := sink.recent(0, 100)
	if len(lines) != 5 {
		t.Fatalf("ring has %d lines, want 5", len(lines))
	}
	for _, l := range lines {
		if l.DBID == 0 {
			t.Errorf("ring line %q still has DBID=0 after Flush", l.Text)
		}
	}
	if stderr.String() != "" {
		t.Errorf("unexpected stderr output: %q", stderr.String())
	}
}

func TestLogSink_ShutdownDrainsChannelAfterCtxCancel(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mockDB := &fakeLogDB{
		insertHook: func(level, tag, text string, call int) error {
			once.Do(func() {
				close(started)
				<-release
			})
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	sink.setDB(ctx, mockDB)

	const total = 100
	for i := 1; i <= total; i++ {
		_, _ = sink.Write([]byte(fmt.Sprintf("2026/01/01 00:00:00 [test] queued entry %03d\n", i)))
	}
	<-started

	// Cancel SetDB's context before logging "shutting down..." (mirrors main.go).
	cancel()
	_, _ = sink.Write([]byte("2026/01/01 00:00:01 shutting down...\n"))

	close(release)
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	inserted := mockDB.snapshotInserted()
	if len(inserted) != total+1 {
		t.Fatalf("inserted %d rows, want %d", len(inserted), total+1)
	}
	if inserted[len(inserted)-1].Text != "shutting down..." {
		t.Errorf("last inserted row = %q, want %q", inserted[len(inserted)-1].Text, "shutting down...")
	}
}

func TestLogSink_TransientInsertRetries(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)

	attemptsByText := map[string]int{}
	var mu sync.Mutex
	mockDB := &fakeLogDB{
		insertHook: func(level, tag, text string, call int) error {
			mu.Lock()
			attemptsByText[text]++
			n := attemptsByText[text]
			mu.Unlock()
			switch text {
			case "[retry] transient-3":
				// Fail initial + 2 retries, succeed on 3rd retry (4th total call).
				if n <= 3 {
					return errors.New("transient connection reset")
				}
			case "[retry] permanent-fail":
				return errors.New("permanent db outage")
			}
			return nil
		},
	}

	sink.setDB(context.Background(), mockDB)
	_, _ = sink.Write([]byte("2026/01/01 00:00:00 [retry] transient-3\n"))
	_, _ = sink.Write([]byte("2026/01/01 00:00:01 [retry] permanent-fail\n"))
	_, _ = sink.Write([]byte("2026/01/01 00:00:02 [retry] after-permanent\n"))

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	// Flush returns nil once the queue finishes draining; permanent DB write
	// failures after bounded retries are reported only to stderr.
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	mu.Lock()
	gotTransientAttempts := attemptsByText["[retry] transient-3"]
	gotPermanentAttempts := attemptsByText["[retry] permanent-fail"]
	mu.Unlock()

	if gotTransientAttempts != 4 {
		t.Errorf("transient-3 attempts = %d, want 4", gotTransientAttempts)
	}
	if gotPermanentAttempts != 4 {
		t.Errorf("permanent-fail attempts = %d, want 4", gotPermanentAttempts)
	}

	inserted := mockDB.snapshotInserted()
	if len(inserted) != 2 {
		t.Fatalf("inserted %d rows, want 2: %+v", len(inserted), inserted)
	}
	if inserted[0].Text != "[retry] transient-3" || inserted[1].Text != "[retry] after-permanent" {
		t.Errorf("unexpected inserted rows: %+v", inserted)
	}
	if !strings.Contains(stderr.String(), "[logsink] db write: permanent db outage") {
		t.Errorf("expected stderr to record permanent failure, got %q", stderr.String())
	}
}

func TestLogSink_OverflowDropAccounting(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)
	sink.dbChCap = 4
	sink.dropWarnInterval = time.Minute

	firstBlocked := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mockDB := &fakeLogDB{
		insertHook: func(level, tag, text string, call int) error {
			once.Do(func() {
				close(firstBlocked)
				<-release
			})
			return nil
		},
	}

	sink.setDB(context.Background(), mockDB)
	_, _ = sink.Write([]byte("2026/01/01 00:00:00 [overflow] trigger\n"))
	<-firstBlocked

	const burst = 20
	for i := 0; i < burst; i++ {
		_, _ = sink.Write([]byte(fmt.Sprintf("2026/01/01 00:00:01 [overflow] burst %d\n", i)))
	}

	dropped := sink.DroppedCount()
	if dropped == 0 {
		t.Fatalf("expected overflow drops > 0 when channel cap=4 and burst=%d", burst)
	}

	close(release)
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	inserted := len(mockDB.snapshotInserted())
	if int64(inserted)+dropped != int64(burst+1) {
		t.Errorf("inserted(%d) + dropped(%d) != total(%d)", inserted, dropped, burst+1)
	}

	warnLines := strings.Count(stderr.String(), "[logsink] db queue full: dropped ")
	if warnLines != 1 {
		t.Errorf("expected 1 rate-limited drop warning on stderr, got %d (%q)", warnLines, stderr.String())
	}
}

func TestLogSink_ConcurrentWritesDuringFlush(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)
	mockDB := &fakeLogDB{}
	sink.setDB(context.Background(), mockDB)

	const workers = 16
	const perWorker = 50
	var writers sync.WaitGroup
	writers.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer writers.Done()
			for i := 0; i < perWorker; i++ {
				_, _ = sink.Write([]byte(fmt.Sprintf("2026/01/01 00:00:00 [conc %d] msg %d\n", id, i)))
			}
		}(w)
	}

	time.Sleep(time.Millisecond)
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("first Flush: %v", err)
	}
	// Idempotent second Flush.
	if err := sink.Flush(flushCtx); err != nil {
		t.Fatalf("second Flush: %v", err)
	}
	writers.Wait()
}

func TestLogSink_FlushTimeoutWhenDBBlocked(t *testing.T) {
	var stderr syncBuffer
	sink := newTestDBLogSink(&stderr)

	blocked := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mockDB := &fakeLogDB{
		insertHook: func(level, tag, text string, call int) error {
			once.Do(func() {
				close(blocked)
				<-release
			})
			return nil
		},
	}

	sink.setDB(context.Background(), mockDB)
	_, _ = sink.Write([]byte("2026/01/01 00:00:00 [timeout] stuck write\n"))
	<-blocked

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer flushCancel()
	err := sink.Flush(flushCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Flush err = %v, want context.DeadlineExceeded", err)
	}

	// Unblock writer so test goroutine exits cleanly.
	close(release)
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer drainCancel()
	if err := sink.Flush(drainCtx); err != nil {
		t.Fatalf("subsequent Flush after unblock: %v", err)
	}
}

func TestLogSink_DisposablePGShutdownRestartReadback(t *testing.T) {
	baseDSN, _, err := db.DSN()
	if err != nil {
		t.Skipf("PostgreSQL DSN not configured: %v", err)
	}
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Skipf("parse ARTEX_PG_DSN: %v", err)
	}

	adminURL := *u
	adminURL.Path = "/postgres"
	adminConn, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Skipf("open postgres admin conn: %v", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Skipf("ping postgres admin conn: %v", err)
	}

	tempDBName := fmt.Sprintf("artex_logsink_e2e_%d", time.Now().UnixNano())
	if _, err := adminConn.Exec(`CREATE DATABASE ` + tempDBName); err != nil {
		_ = adminConn.Close()
		t.Fatalf("create temporary database %s: %v", tempDBName, err)
	}
	t.Cleanup(func() {
		_, _ = adminConn.Exec(`DROP DATABASE IF EXISTS ` + tempDBName + ` WITH (FORCE)`)
		_ = adminConn.Close()
	})

	tempURL := *u
	tempURL.Path = "/" + tempDBName
	tempDSN := tempURL.String()

	// Build the real artex binary into t.TempDir() so config.BaseDir() and jwt.key are isolated.
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "artex")
	dataDir := filepath.Join(workDir, "data")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/artex")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/artex: %v\n%s", err, out)
	}

	startArtex := func(label string) (*exec.Cmd, string, *syncBuffer) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("%s: listen ephemeral port: %v", label, err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		var logs syncBuffer
		cmd := exec.Command(binPath, "-addr", addr, "-data", dataDir, "-proxy", "")
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), "ARTEX_PG_DSN="+tempDSN)
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatalf("%s: start artex: %v", label, err)
		}

		baseURL := "http://" + addr
		client := &http.Client{Timeout: 2 * time.Second}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := client.Get(baseURL + "/api/health")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return cmd, baseURL, &logs
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("%s: artex did not become healthy in time:\n%s", label, logs.String())
		return nil, "", nil
	}

	// Phase 1: Start server, init admin auth, emit 500 AUDIT_TEST_MARKER_001..500 via POST /api/llm.
	cmd1, baseURL1, logs1 := startArtex("run1")
	stopped1 := false
	t.Cleanup(func() {
		if !stopped1 && cmd1.Process != nil {
			_ = cmd1.Process.Kill()
			_ = cmd1.Wait()
		}
	})

	httpClient := &http.Client{Timeout: 10 * time.Second}
	const adminPass = "AuditTestPassword123!"
	token1 := mustPostAuthToken(t, httpClient, baseURL1+"/api/auth/init", adminPass)

	const markerCount = 500
	for i := 1; i <= markerCount; i++ {
		marker := fmt.Sprintf("AUDIT_TEST_MARKER_%03d", i)
		payload := fmt.Sprintf(`{"provider":"openai","model":%q,"base_url":"http://127.0.0.1:1","api_key":"sk-audit-test"}`, marker)
		req, err := http.NewRequest(http.MethodPost, baseURL1+"/api/llm", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("new request %s: %v", marker, err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token1)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/llm (%s): %v", marker, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/llm (%s) status=%d body=%s", marker, resp.StatusCode, string(body))
		}
	}

	// Immediately send SIGTERM without sleeping to verify graceful drain on shutdown.
	if err := cmd1.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to run1: %v", err)
	}
	if err := cmd1.Wait(); err != nil {
		t.Fatalf("run1 exit error: %v\nlogs:\n%s", err, logs1.String())
	}
	stopped1 = true

	// Phase 2: Restart artex against the same disposable PostgreSQL database.
	cmd2, baseURL2, logs2 := startArtex("run2")
	t.Cleanup(func() {
		if cmd2.Process != nil {
			_ = cmd2.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- cmd2.Wait() }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd2.Process.Kill()
				<-done
			}
		}
	})

	// Verify directly in PostgreSQL server_logs table.
	pgConn, err := sql.Open("pgx", tempDSN)
	if err != nil {
		t.Fatalf("open temp db: %v", err)
	}
	defer pgConn.Close()

	rows, err := pgConn.Query(`SELECT text FROM server_logs ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("query server_logs: %v", err)
	}
	var dbTexts []string
	for rows.Next() {
		var txt string
		if err := rows.Scan(&txt); err != nil {
			_ = rows.Close()
			t.Fatalf("scan server_logs: %v", err)
		}
		dbTexts = append(dbTexts, txt)
	}
	_ = rows.Close()
	assertMarkersAndShutdown(t, "PostgreSQL server_logs", dbTexts, markerCount)

	// Verify via paginated GET /api/logs/history on the restarted server.
	token2 := mustPostAuthToken(t, httpClient, baseURL2+"/api/auth/login", adminPass)
	var apiTexts []string
	var before int64
	for page := 0; page < 20; page++ {
		endpoint := fmt.Sprintf("%s/api/logs/history?limit=200", baseURL2)
		if before > 0 {
			endpoint = fmt.Sprintf("%s/api/logs/history?before=%d&limit=200", baseURL2, before)
		}
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatalf("new history request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token2)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", endpoint, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s\nlogs2:\n%s", endpoint, resp.StatusCode, string(body), logs2.String())
		}
		var payload struct {
			Items   []LogLine `json:"items"`
			HasMore bool      `json:"has_more"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("decode history response: %v", err)
		}
		if len(payload.Items) == 0 {
			break
		}
		for _, item := range payload.Items {
			apiTexts = append(apiTexts, item.Text)
		}
		before = payload.Items[0].DBID
		if !payload.HasMore {
			break
		}
	}
	assertMarkersAndShutdown(t, "GET /api/logs/history", apiTexts, markerCount)
}

func mustPostAuthToken(t *testing.T, client *http.Client, endpoint, password string) string {
	t.Helper()
	body := fmt.Sprintf(`{"username":"audit-admin","email":"audit-admin@example.invalid","display_name":"Audit Admin","password":%q}`, password)
	resp, err := client.Post(endpoint, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status=%d body=%s", endpoint, resp.StatusCode, string(raw))
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			return c.Value
		}
	}
	t.Fatalf("POST %s missing %s session cookie: %s", endpoint, sessionCookieName, string(raw))
	return ""
}

func assertMarkersAndShutdown(t *testing.T, source string, texts []string, markerCount int) {
	t.Helper()
	foundShutdown := false
	foundMarkers := make(map[string]bool, markerCount)
	for _, txt := range texts {
		if strings.Contains(txt, "shutting down...") {
			foundShutdown = true
		}
		if idx := strings.Index(txt, "AUDIT_TEST_MARKER_"); idx >= 0 {
			end := idx + len("AUDIT_TEST_MARKER_000")
			if end <= len(txt) {
				foundMarkers[txt[idx:end]] = true
			}
		}
	}
	if !foundShutdown {
		t.Errorf("%s: missing %q entry (total rows scanned=%d)", source, "shutting down...", len(texts))
	}
	var missing []string
	for i := 1; i <= markerCount; i++ {
		m := fmt.Sprintf("AUDIT_TEST_MARKER_%03d", i)
		if !foundMarkers[m] {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		preview := missing
		if len(preview) > 10 {
			preview = preview[:10]
		}
		t.Errorf("%s: missing %d/%d markers (first missing: %v)", source, len(missing), markerCount, preview)
	}
}

func TestLogSinkConcurrentAddAndUnsubscribe(t *testing.T) {
	sink := newTestLogSink(512, io.Discard)
	sink.dbCh = make(chan dbWriteReq, 64)

	const (
		writers     = 4
		subscribers = 8
		iterations  = 400
	)

	var wg sync.WaitGroup
	start := make(chan struct{})

	for w := range writers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := range iterations {
				sink.add(LogLine{
					TS:    time.Now().Format(time.RFC3339),
					Level: "info",
					Tag:   "test",
					Text:  fmt.Sprintf("writer=%d iter=%d", id, i),
				})
			}
		}(w)
	}

	for range subscribers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range iterations {
				ch, unsub := sink.subscribe()
				select {
				case <-ch:
				default:
				}
				// Verify repeated unsubscribe calls are safe and idempotent.
				unsub()
				unsub()
			}
		}()
	}

	close(start)
	wg.Wait()

	lines, cursor := sink.recent(0, 512)
	wantCursor := int64(writers * iterations)
	if cursor != wantCursor {
		t.Fatalf("cursor = %d, want %d", cursor, wantCursor)
	}
	if len(lines) != 512 {
		t.Fatalf("len(recent) = %d, want 512", len(lines))
	}
	for i := 1; i < len(lines); i++ {
		if lines[i].Seq != lines[i-1].Seq+1 {
			t.Fatalf("non-contiguous seq at %d: %d followed by %d", i, lines[i-1].Seq, lines[i].Seq)
		}
	}
}

func TestLogSinkFullSubscriberDoesNotBlockAndRecovers(t *testing.T) {
	var stderrBuf bytes.Buffer
	sink := newTestLogSink(1000, &stderrBuf)

	// Slow subscriber that never drains its 256-entry buffer.
	slowCh, slowUnsub := sink.subscribe()
	defer slowUnsub()

	const totalWrites = 400
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range totalWrites {
			msg := fmt.Sprintf("[test] line %d\n", i)
			n, err := sink.Write([]byte(msg))
			if err != nil {
				t.Errorf("Write(%d) error = %v", i, err)
				return
			}
			if n != len(msg) {
				t.Errorf("Write(%d) n = %d, want %d", i, n, len(msg))
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logSinkT.Write blocked on a full subscriber channel")
	}

	// Verify stderr passthrough received all written lines.
	if got := strings.Count(stderrBuf.String(), "\n"); got != totalWrites {
		t.Fatalf("stderr passthrough line count = %d, want %d", got, totalWrites)
	}

	// Slow subscriber buffer should be capped at 256 without blocking writers.
	if got := len(slowCh); got != 256 {
		t.Fatalf("slow subscriber buffered len = %d, want 256", got)
	}

	// Disconnect the slow subscriber; channel should close cleanly.
	slowUnsub()
	drained := 0
	for range slowCh {
		drained++
	}
	if drained != 256 {
		t.Fatalf("drained %d lines from closed slow subscriber, want 256", drained)
	}

	// Reconnect a fresh subscriber, catch up via recent, and verify live delivery.
	freshCh, freshUnsub := sink.subscribe()
	defer freshUnsub()

	history, cursor := sink.recent(0, 1000)
	if cursor != totalWrites {
		t.Fatalf("cursor = %d, want %d", cursor, totalWrites)
	}
	if len(history) != totalWrites {
		t.Fatalf("history len = %d, want %d", len(history), totalWrites)
	}

	if _, err := sink.Write([]byte("[test] after reconnect\n")); err != nil {
		t.Fatalf("Write after reconnect error = %v", err)
	}

	select {
	case got := <-freshCh:
		if got.Seq != totalWrites+1 {
			t.Fatalf("reconnected live line seq = %d, want %d", got.Seq, totalWrites+1)
		}
		if got.Tag != "test" || got.Text != "[test] after reconnect" {
			t.Fatalf("unexpected live line: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live line on reconnected subscriber")
	}
}
