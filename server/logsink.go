package server

import (
	"context"
	"io"
	"log"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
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

	dbOnce sync.Once
	dbCh   chan dbWriteReq // buffered async channel; nil until SetDB is called
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async goroutine that persists every subsequent log line to DB.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.mu.Unlock()

		// Restore last 100 rows from DB → prepend to ring as history context.
		if logs, err := pg.RecentLogs(100); err == nil && len(logs) > 0 {
			s.mu.Lock()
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
			s.mu.Unlock()
		}

		// Async writer: picks from channel and inserts into server_logs.
		// Uses os.Stderr directly to report errors and avoids recursive log calls.
		go func() {
			for {
				select {
				case req, ok := <-ch:
					if !ok {
						return
					}
					id, err := pg.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
					if err != nil {
						_, _ = os.Stderr.Write([]byte(scrubLogText("[logsink] db write: " + err.Error() + "\n")))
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
				case <-ctx.Done():
					return
				}
			}
		}()
	})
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
	ch := s.dbCh
	subs := make([]chan LogLine, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()

	// Async DB write (non-blocking; drops if channel is full under extreme load).
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
		}
	}

	for _, sub := range subs {
		select {
		case sub <- l:
		default:
		}
	}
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
			s.mu.Unlock()
			close(ch)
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
