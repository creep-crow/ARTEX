package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startTestProxy(t *testing.T, dir string) (*Traffic, *http.Client) {
	t.Helper()
	addr := freeTCPAddr(t)
	tr, err := Open(dir, addr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	proxyURL, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatalf("parse proxy addr: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 32,
		},
		Timeout: 10 * time.Second,
	}
	return tr, client
}

func TestOpenConfiguresWALAndSynchronousNormal(t *testing.T) {
	tr, _ := openTraffic(t)

	var journalMode string
	if err := tr.DB().QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("PRAGMA journal_mode = %q, want wal", journalMode)
	}

	var syncMode int
	if err := tr.DB().QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("PRAGMA synchronous: %v", err)
	}
	if syncMode != 1 {
		t.Fatalf("PRAGMA synchronous = %d, want 1 (NORMAL)", syncMode)
	}
}

func TestProxiedRequestsDoNotBlockDuringHostDeleteStageOrExportLock(t *testing.T) {
	dir := t.TempDir()
	tr, client := startTestProxy(t, dir)
	defer tr.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "hello-%s", r.URL.RawQuery)
	}))
	defer srv.Close()

	// Seed a row for a separate host so StageDeleteHostsExact has something to stage.
	tr.record(newFlow("delete-me.example.com", "GET", "/seed", nil, []byte("seed-body")))

	// 1. Hold exclusive store lock via HostDeleteStage (simulates PostgreSQL archive commit wait).
	stage, err := tr.StageDeleteHostsExact([]string{"delete-me.example.com"})
	if err != nil {
		t.Fatalf("StageDeleteHostsExact: %v", err)
	}

	// Send concurrent proxied requests while stage holds t.wmu.Lock().
	const nReqs = 16
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, nReqs)
	for i := 0; i < nReqs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.Get(fmt.Sprintf("%s/during-stage?i=%d", srv.URL, i))
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		_ = stage.Rollback()
		t.Fatalf("proxied request failed during HostDeleteStage: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		_ = stage.Rollback()
		t.Fatalf("proxied requests stalled during HostDeleteStage: took %s", elapsed)
	}
	if err := stage.Commit(); err != nil {
		t.Fatalf("stage.Commit: %v", err)
	}

	// 2. Also verify sink.Response does not block while a shared read lock (as in ExportHosts/ReadEvidence) is held.
	tr.wmu.RLock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s := &sink{t: tr}
		for i := 0; i < 8; i++ {
			s.Response(newFlow("live.example.com", "GET", fmt.Sprintf("/during-export/%d", i), nil, []byte("ok")))
		}
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		tr.wmu.RUnlock()
		t.Fatal("sink.Response blocked while t.wmu.RLock() was held")
	}
	tr.wmu.RUnlock()

	// All 16 proxied requests + 8 sink requests must flush cleanly.
	tr.Flush()
	u, _ := url.Parse(srv.URL)
	rows, err := tr.Search(u.Hostname(), 0, 100)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(rows) != nReqs {
		t.Fatalf("Search(%s) = %d rows, want %d", u.Hostname(), len(rows), nReqs)
	}
	liveRows, err := tr.Search("live.example.com", 0, 100)
	if err != nil {
		t.Fatalf("Search live.example.com: %v", err)
	}
	if len(liveRows) != 8 {
		t.Fatalf("Search(live.example.com) = %d rows, want 8", len(liveRows))
	}
}

func TestCloseFlushesAllEnqueuedExchangesQueryableAfterReopen(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Make timer long so items are definitely still buffered unless Close drains them.
	tr.qmu.Lock()
	tr.flushInterval = 10 * time.Second
	tr.batchSize = 100
	tr.qmu.Unlock()

	const total = 25
	s := &sink{t: tr}
	for i := 0; i < total; i++ {
		body := []byte(fmt.Sprintf("shutdown-payload-%02d", i))
		if i == 0 {
			// Include a spilled body > maxInlineBody to verify blob durability on Close.
			body = bytes.Repeat([]byte("SPILL_SHUTDOWN_MARKER_"), (maxInlineBody/22)+10)
		}
		s.Response(newFlow("shutdown.example.com", "POST", fmt.Sprintf("/item/%d", i), []byte("req"), body))
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	stats := tr.Stats()
	if stats.Queued != total || stats.Flushed != total || stats.Dropped != 0 {
		t.Fatalf("Stats after Close = %+v, want Queued=%d Flushed=%d Dropped=0", stats, total, total)
	}

	// Reopen and verify every single exchange is persisted and searchable.
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer tr2.Close()

	cnt, err := tr2.Count()
	if err != nil {
		t.Fatalf("Count after reopen: %v", err)
	}
	if cnt != total {
		t.Fatalf("Count after reopen = %d, want %d", cnt, total)
	}
	hits, err := tr2.query("shutdown.example.com", "", "shutdown-payload-24", 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("query after reopen hits=%d err=%v, want 1", len(hits), err)
	}
	spillHits, err := tr2.query("shutdown.example.com", "", "SPILL_SHUTDOWN_MARKER_", 0, 10)
	if err != nil || len(spillHits) != 1 {
		t.Fatalf("spilled query after reopen hits=%d err=%v, want 1", len(spillHits), err)
	}
}

func TestQueueMemoryCapEnforcesBackpressureAndTracksCounters(t *testing.T) {
	tr, _ := openTraffic(t)

	// Configure a tight byte cap and short enqueue timeout.
	tr.qmu.Lock()
	tr.queueMaxBytes = 512 * 1024 // 512 KiB
	tr.queueMaxItems = 100
	tr.batchSize = 1
	tr.enqueueTimeout = 5 * time.Millisecond
	tr.qmu.Unlock()

	// Pause writerLoop by holding t.wmu.Lock() so items accumulate in the queue.
	tr.wmu.Lock()
	s := &sink{t: tr}
	largeBody := bytes.Repeat([]byte("X"), 200*1024) // 200 KiB each
	const attempts = 20
	for i := 0; i < attempts; i++ {
		s.Response(newFlow("burst.example.com", "GET", fmt.Sprintf("/big/%d", i), nil, largeBody))
	}

	tr.qmu.Lock()
	queuedBytes := tr.queueBytes
	queuedLen := len(tr.queue)
	tr.qmu.Unlock()

	// Release writer so queued items drain cleanly.
	tr.wmu.Unlock()
	tr.Flush()

	if queuedBytes > 512*1024 {
		t.Fatalf("queueBytes = %d exceeded cap %d", queuedBytes, 512*1024)
	}
	if queuedLen > 3 {
		t.Fatalf("queuedLen = %d unexpectedly large for 512 KiB cap with 200 KiB bodies", queuedLen)
	}

	stats := tr.Stats()
	if stats.Dropped == 0 {
		t.Fatalf("expected dropped > 0 under sustained large-body burst while writer paused, got %+v", stats)
	}
	if stats.Queued+stats.Dropped != attempts {
		t.Fatalf("Queued(%d) + Dropped(%d) != attempts(%d)", stats.Queued, stats.Dropped, attempts)
	}
	if stats.Flushed != stats.Queued {
		t.Fatalf("Flushed(%d) != Queued(%d) after Flush", stats.Flushed, stats.Queued)
	}
}

func TestFlushBarrierBeforeMaintenanceAndEvidenceReads(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.qmu.Lock()
	tr.flushInterval = 10 * time.Second
	tr.batchSize = 100
	tr.qmu.Unlock()

	s := &sink{t: tr}
	big := bytes.Repeat([]byte("EVIDENCE_BLOB_DATA_"), (maxInlineBody/19)+10)
	s.Response(newFlow("barrier.example.com", "POST", "/submit", []byte("req-body"), big))

	// ExportHosts must flush automatically before exporting.
	exportDir := filepath.Join(t.TempDir(), "export")
	exported, err := tr.ExportHosts([]string{"barrier.example.com"}, exportDir)
	if err != nil || exported != 1 {
		t.Fatalf("ExportHosts exported=%d err=%v, want 1", exported, err)
	}

	// Enqueue another item and verify ReadEvidence flushes and reads it under RLock.
	s.Response(newFlow("barrier.example.com", "GET", "/second", nil, []byte("second-body")))
	rows, err := tr.Search("barrier.example.com", 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Search rows=%d err=%v, want 2", len(rows), err)
	}
	var gotBodies int
	if err := tr.ReadEvidence(context.Background(), []string{rows[0].ID, rows[1].ID}, func(e EvidenceExchange) error {
		b, err := io.ReadAll(e.Response)
		if err != nil {
			return err
		}
		if len(b) == 0 {
			return fmt.Errorf("empty response body for %s", e.ID)
		}
		gotBodies++
		return nil
	}); err != nil {
		t.Fatalf("ReadEvidence: %v", err)
	}
	if gotBodies != 2 {
		t.Fatalf("ReadEvidence read %d bodies, want 2", gotBodies)
	}

	// Verify DeleteHost flushes and deletes all rows, and ImportArchive restores from exportDir.
	s.Response(newFlow("barrier.example.com", "GET", "/third", nil, []byte("third-body")))
	deleted, err := tr.DeleteHost("barrier.example.com")
	if err != nil || deleted != 3 {
		t.Fatalf("DeleteHost deleted=%d err=%v, want 3", deleted, err)
	}

	imported, err := tr.ImportArchive(exportDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v, want 1", imported, err)
	}

	// Verify no temp files leaked in _blobs.
	blobsRoot := filepath.Join(tr.dir, "_blobs")
	_ = filepath.Walk(blobsRoot, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasPrefix(info.Name(), ".tmp-") {
			t.Errorf("leaked temp blob file: %s", p)
		}
		return nil
	})
}
