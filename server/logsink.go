package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

var (
	reLogURL         = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\]\)]+`)
	reLogURLUserinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^\s/"'<>]+@)`)
	reLogHeader      = regexp.MustCompile(`(?i)\b(Authorization|Proxy-Authorization|Set-Cookie|Cookie)(\s*[:=]\s*)"([^"\r\n]*)"|\b(Authorization|Proxy-Authorization|Set-Cookie|Cookie)(\s*[:=]\s*)'([^'\r\n]*)'|(^|[\s,(;])(Authorization|Proxy-Authorization|Set-Cookie|Cookie)(\s*:\s*)([^"'\s\r\n][^\r\n]*)`)
)

// scrubLogText deterministically masks sensitive credentials, headers, URLs/DSNs,
// JWTs, API keys, and PEM private keys in backend log text.
func scrubLogText(text string) string {
	if text == "" {
		return text
	}
	out := reLogURL.ReplaceAllStringFunc(text, scrubEmbeddedURL)
	matches := reLogHeader.FindAllStringSubmatchIndex(out, -1)
	if len(matches) == 0 {
		return traffic.RedactTextPatterns(out)
	}
	var b strings.Builder
	b.Grow(len(out))
	last := 0
	for _, m := range matches {
		if m[0] > last {
			b.WriteString(traffic.RedactTextPatterns(out[last:m[0]]))
		}
		switch {
		case m[2] >= 0: // double-quoted header
			name := out[m[2]:m[3]]
			sep := out[m[4]:m[5]]
			val := out[m[6]:m[7]]
			b.WriteString(name)
			b.WriteString(sep)
			b.WriteByte('"')
			b.WriteString(traffic.RedactHeaderValue(name, val))
			b.WriteByte('"')
		case m[8] >= 0: // single-quoted header
			name := out[m[8]:m[9]]
			sep := out[m[10]:m[11]]
			val := out[m[12]:m[13]]
			b.WriteString(name)
			b.WriteString(sep)
			b.WriteByte('\'')
			b.WriteString(traffic.RedactHeaderValue(name, val))
			b.WriteByte('\'')
		case m[16] >= 0: // unquoted colon-delimited header
			prefix := out[m[14]:m[15]]
			name := out[m[16]:m[17]]
			sep := out[m[18]:m[19]]
			val := out[m[20]:m[21]]
			b.WriteString(prefix)
			b.WriteString(name)
			b.WriteString(sep)
			b.WriteString(traffic.RedactHeaderValue(name, val))
		default:
			b.WriteString(traffic.RedactTextPatterns(out[m[0]:m[1]]))
		}
		last = m[1]
	}
	if last < len(out) {
		b.WriteString(traffic.RedactTextPatterns(out[last:]))
	}
	return b.String()
}

func scrubEmbeddedURL(raw string) string {
	if _, err := url.Parse(raw); err == nil {
		redacted := traffic.RedactURL(raw)
		return strings.ReplaceAll(redacted, "%5BREDACTED%5D@", traffic.RedactedPlaceholder+"@")
	}
	fallback := reLogURLUserinfo.ReplaceAllString(raw, "${1}"+traffic.RedactedPlaceholder+"@")
	return traffic.RedactTextPatterns(fallback)
}

const (
	defaultDBChCap          = 2000
	defaultRetryBackoff     = 50 * time.Millisecond
	defaultDropWarnInterval = 10 * time.Second
	logInsertMaxRetries     = 3
)

// logDB is the minimal DB surface required by logSinkT (satisfied by *db.DB).
type logDB interface {
	InsertLog(level, tag, text string) (int64, error)
	RecentLogs(limit int) ([]*db.DBLog, error)
}

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu   sync.Mutex
	ring []LogLine
	cap  int
	seq  int64
	subs map[chan LogLine]struct{}
	out  io.Writer // passthrough (stderr)

	dbOnce   sync.Once
	dbCh     chan dbWriteReq // buffered async channel; nil until SetDB is called or after Flush
	dbClosed bool
	wg       sync.WaitGroup

	dropped      atomic.Int64
	lastDropWarn atomic.Int64

	// Optional overrides for deterministic unit tests (zero uses production defaults).
	dbChCap          int
	retryBackoff     time.Duration
	dropWarnInterval time.Duration
	errOut           io.Writer
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// FlushLogs stops enqueueing new DB log writes, closes the async channel, and
// waits until the writer goroutine drains all buffered entries or ctx expires.
// A nil return only indicates that the queue finished draining before ctx
// expired; permanent DB write failures after bounded retries are written only
// to stderr and do not cause FlushLogs to return an error.
func FlushLogs(ctx context.Context) error { return logSink.Flush(ctx) }

func (s *logSinkT) writeStderr(msg string) {
	w := s.errOut
	if w == nil {
		w = os.Stderr
	}
	_, _ = io.WriteString(w, msg)
}

// DroppedCount returns the total number of log entries dropped due to a full DB queue.
func (s *logSinkT) DroppedCount() int64 { return s.dropped.Load() }

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Enqueues pre-SetDB startup entries already in the ring (DBID == 0).
//  3. Starts an async goroutine that persists queued and subsequent log lines to DB
//     until Flush closes the channel and drains all pending writes.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.setDB(ctx, pg)
}

func (s *logSinkT) setDB(_ context.Context, pg logDB) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		// Restore last 100 rows from DB before locking so DB I/O does not hold s.mu.
		logs, recentErr := pg.RecentLogs(100)

		chCap := s.dbChCap
		if chCap <= 0 {
			chCap = defaultDBChCap
		}

		s.mu.Lock()
		if s.dbClosed {
			s.mu.Unlock()
			return
		}

		// Snapshot pre-SetDB startup entries (DBID == 0) in order before prepending history.
		pending := make([]dbWriteReq, 0, len(s.ring))
		for _, l := range s.ring {
			if l.DBID == 0 {
				pending = append(pending, dbWriteReq{seq: l.Seq, ll: l})
			}
		}

		if recentErr == nil && len(logs) > 0 {
			restored := make([]LogLine, 0, len(logs))
			for _, l := range logs {
				s.seq++
				restored = append(restored, LogLine{
					Seq:   s.seq,
					DBID:  l.ID,
					TS:    l.CreatedAt.Format(time.RFC3339),
					Level: l.Level,
					Tag:   l.Tag,
					Text:  scrubLogText(l.Text),
				})
			}
			// Prepend history before any in-memory startup logs already in ring.
			s.ring = append(restored, s.ring...)
			if len(s.ring) > s.cap {
				s.ring = s.ring[len(s.ring)-s.cap:]
			}
		}

		ch := make(chan dbWriteReq, chCap)
		s.dbCh = ch
		for _, req := range pending {
			s.enqueueLocked(req)
		}
		s.wg.Add(1)
		s.mu.Unlock()

		// Async writer: drains channel until closed by Flush and inserts into server_logs.
		// Uses os.Stderr directly to report errors and avoids recursive log calls.
		go func() {
			defer s.wg.Done()
			for req := range ch {
				id, err := s.insertWithRetry(pg, req.ll)
				if err != nil {
					s.writeStderr(scrubLogText("[logsink] db write: " + err.Error() + "\n"))
					continue
				}
				// Stamp DBID back into the ring entry so history pagination works.
				s.mu.Lock()
				for i := range s.ring {
					if s.ring[i].Seq == req.seq {
						s.ring[i].DBID = id
						break
					}
				}
				s.mu.Unlock()
			}
		}()
	})
}

func (s *logSinkT) insertWithRetry(pg logDB, ll LogLine) (int64, error) {
	backoff := s.retryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}
	var lastErr error
	for attempt := 0; attempt <= logInsertMaxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(backoff)
			backoff *= 2
		}
		id, err := pg.InsertLog(ll.Level, ll.Tag, ll.Text)
		if err == nil {
			return id, nil
		}
		lastErr = err
	}
	return 0, lastErr
}

// Flush stops enqueueing new DB writes, closes the async channel, and waits
// until the writer goroutine drains all buffered entries or ctx expires.
// A nil return only indicates that the queue finished draining before ctx
// expired; permanent DB write failures after bounded retries are written only
// to stderr and do not cause Flush to return an error.
func (s *logSinkT) Flush(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !s.dbClosed {
		s.dbClosed = true
		if s.dbCh != nil {
			close(s.dbCh)
			s.dbCh = nil
		}
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// enqueueLocked performs a non-blocking send to s.dbCh; caller must hold s.mu.
func (s *logSinkT) enqueueLocked(req dbWriteReq) {
	if s.dbCh == nil || s.dbClosed {
		return
	}
	select {
	case s.dbCh <- req:
	default:
		total := s.dropped.Add(1)
		interval := s.dropWarnInterval
		if interval <= 0 {
			interval = defaultDropWarnInterval
		}
		now := time.Now().UnixNano()
		prev := s.lastDropWarn.Load()
		if prev == 0 || now-prev >= int64(interval) {
			if s.lastDropWarn.CompareAndSwap(prev, now) {
				s.writeStderr(fmt.Sprintf("[logsink] db queue full: dropped %d log(s)\n", total))
			}
		}
	}
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	scrubbed := scrubLogText(string(p))
	_, _ = s.out.Write([]byte(scrubbed)) // keep the terminal output
	line := strings.TrimRight(scrubbed, "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	// Non-blocking enqueue and subscriber fanout under s.mu prevent
	// send-on-closed-channel races during Flush and concurrent unsubscribe.
	s.enqueueLocked(dbWriteReq{seq: l.Seq, ll: l})
	for sub := range s.subs {
		select {
		case sub <- l:
		default:
		}
	}
	s.mu.Unlock()
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			close(ch)
			s.mu.Unlock()
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") && !strings.HasPrefix(msg, traffic.RedactedPlaceholder) {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	for _, k := range []string{"fatal", "panic", "error", "err:", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "禁用", "skip", "stopped", "⚠", "重试"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}
