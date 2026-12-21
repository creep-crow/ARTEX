package server

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestLogSink(cap int, out io.Writer) *logSinkT {
	if out == nil {
		out = io.Discard
	}
	return &logSinkT{
		cap:  cap,
		subs: map[chan LogLine]struct{}{},
		out:  out,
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
