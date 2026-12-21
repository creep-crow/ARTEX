package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultReplayTimeoutMS        = 15000
	minReplayTimeoutMS            = 1000
	maxReplayTimeoutMS            = 60000
	defaultReplayMaxResponseBytes = 2 * 1024 * 1024
	minReplayMaxResponseBytes     = 1024
	maxReplayMaxResponseBytes     = 10 * 1024 * 1024
	maxReplayRedirects            = 10
)

// ErrLocalTargetBlocked indicates a replay target resolved to a loopback,
// local-interface, or ARTEX control API address without explicit opt-in.
var ErrLocalTargetBlocked = errors.New("目标为本地/回环地址或 ARTEX 控制接口，默认已拦截；如需请求请显式启用「允许本地目标」")

// ErrInvalidReplayRequest indicates a malformed or incomplete replay request.
var ErrInvalidReplayRequest = errors.New("重放请求格式无效")

// ReplayRequest specifies a stateless HTTP replay execution.
type ReplayRequest struct {
	ExchangeID       string   `json:"exchange_id,omitempty"`
	RawRequest       string   `json:"raw_request,omitempty"`
	Scheme           string   `json:"scheme,omitempty"`
	Host             string   `json:"host,omitempty"`
	FollowRedirects  bool     `json:"follow_redirects,omitempty"`
	TimeoutMS        int      `json:"timeout_ms,omitempty"`
	MaxResponseBytes int64    `json:"max_response_bytes,omitempty"`
	AllowLocal       bool     `json:"allow_local,omitempty"`
	ControlHosts     []string `json:"-"` // Server-supplied ARTEX control API hosts to block when AllowLocal is false.
}

// ReplayResult carries the live HTTP response returned by a stateless replay.
type ReplayResult struct {
	Status      int                 `json:"status"`
	StatusText  string              `json:"status_text"`
	Proto       string              `json:"proto"`
	ElapsedMS   int64               `json:"elapsed_ms"`
	Headers     map[string][]string `json:"headers"`
	Body        string              `json:"body"`
	BodySize    int                 `json:"body_size"`
	Truncated   bool                `json:"truncated"`
	Binary      bool                `json:"binary"`
	RawResponse string              `json:"raw_response"`
	FinalURL    string              `json:"final_url"`
}

var blobMarkerRe = regexp.MustCompile(`(?s)\n?…\[truncated\] @blob sha256:([0-9a-f]{64}) \(len=(\d+)\)\s*$`)

type parsedRawRequest struct {
	method  string
	target  string
	proto   string
	headers [][2]string
	body    []byte
	blobRef string
}

// Replay executes a single stateless HTTP request either from a recorded
// exchange ID (resolving spilled blobs from disk) or from edited raw HTTP text.
// When Traffic.upstream is configured, the request is routed through it.
func (t *Traffic) Replay(ctx context.Context, req ReplayRequest) (*ReplayResult, error) {
	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = defaultReplayTimeoutMS
	}
	if timeoutMS < minReplayTimeoutMS {
		timeoutMS = minReplayTimeoutMS
	}
	if timeoutMS > maxReplayTimeoutMS {
		timeoutMS = maxReplayTimeoutMS
	}

	maxRespBytes := req.MaxResponseBytes
	if maxRespBytes <= 0 {
		maxRespBytes = defaultReplayMaxResponseBytes
	}
	if maxRespBytes < minReplayMaxResponseBytes {
		maxRespBytes = minReplayMaxResponseBytes
	}
	if maxRespBytes > maxReplayMaxResponseBytes {
		maxRespBytes = maxReplayMaxResponseBytes
	}

	var storedURL string
	var storedMethod string
	var storedReqHead string
	var storedReqBody []byte
	var storedReqBlob string

	if id := strings.TrimSpace(req.ExchangeID); id != "" {
		if t == nil {
			return nil, errors.New("流量存储不可用")
		}
		meta, head, body, blobHash, err := t.loadFullRequest(id)
		if err != nil {
			return nil, fmt.Errorf("读取原始流量 %s 失败: %w", id, err)
		}
		storedURL = meta.URL
		storedMethod = meta.Method
		storedReqHead = head
		storedReqBody = body
		storedReqBlob = blobHash
	}

	var method string
	var targetURL *url.URL
	var headers [][2]string
	var bodyReader io.Reader
	var bodyLen int64
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()

	rawTrimmed := strings.TrimSpace(req.RawRequest)
	if rawTrimmed == "" {
		if storedURL == "" {
			return nil, fmt.Errorf("%w: 需要提供 exchange_id 或 raw_request", ErrInvalidReplayRequest)
		}
		parsed, err := parseRawHTTPRequest(storedReqHead + "\n")
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidReplayRequest, err)
		}
		method = parsed.method
		if method == "" {
			method = storedMethod
		}
		headers = parsed.headers
		u, err := resolveReplayURL(parsed.target, headers, req.Scheme, req.Host, storedURL)
		if err != nil {
			return nil, err
		}
		targetURL = u
		if storedReqBlob != "" {
			f, sz, err := t.Blob(storedReqBlob)
			if err != nil {
				return nil, fmt.Errorf("读取请求正文 blob 失败: %w", err)
			}
			closers = append(closers, f)
			bodyReader = f
			bodyLen = sz
		} else if len(storedReqBody) > 0 {
			bodyReader = bytes.NewReader(storedReqBody)
			bodyLen = int64(len(storedReqBody))
		}
	} else {
		parsed, err := parseRawHTTPRequest(req.RawRequest)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidReplayRequest, err)
		}
		method = parsed.method
		headers = parsed.headers
		u, err := resolveReplayURL(parsed.target, headers, req.Scheme, req.Host, storedURL)
		if err != nil {
			return nil, err
		}
		targetURL = u
		if parsed.blobRef != "" && t != nil {
			f, sz, err := t.Blob(parsed.blobRef)
			if err != nil {
				return nil, fmt.Errorf("读取请求正文 blob 失败: %w", err)
			}
			closers = append(closers, f)
			bodyReader = f
			bodyLen = sz
		} else if len(parsed.body) > 0 {
			bodyReader = bytes.NewReader(parsed.body)
			bodyLen = int64(len(parsed.body))
		}
	}

	if targetURL.Scheme != "http" && targetURL.Scheme != "https" {
		return nil, fmt.Errorf("%w: 仅支持 http 或 https 协议", ErrInvalidReplayRequest)
	}

	localAddrs := localInterfaceIPs()
	controlHosts := normalizeControlHosts(req.ControlHosts)
	if !req.AllowLocal {
		if err := checkTargetAllowed(ctx, targetURL, localAddrs, controlHosts); err != nil {
			return nil, err
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, method, targetURL.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidReplayRequest, err)
	}
	if bodyLen > 0 {
		httpReq.ContentLength = bodyLen
	} else {
		httpReq.ContentLength = 0
	}

	var explicitHost string
	for _, h := range headers {
		k, v := strings.TrimSpace(h[0]), strings.TrimSpace(h[1])
		if k == "" {
			continue
		}
		lk := strings.ToLower(k)
		// Let net/http manage hop-by-hop framing headers so edited bodies always
		// carry an accurate Content-Length.
		if lk == "content-length" || lk == "transfer-encoding" || lk == "proxy-connection" {
			continue
		}
		if lk == "host" {
			explicitHost = v
			continue
		}
		httpReq.Header.Add(k, v)
	}
	if explicitHost != "" {
		httpReq.Host = explicitHost
	}

	upstream := t.UpstreamProxy()
	dialer := &net.Dialer{
		Timeout:   time.Duration(timeoutMS) * time.Millisecond,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // Pentest replay targets frequently use self-signed certs.
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: time.Duration(timeoutMS) * time.Millisecond,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			if !req.AllowLocal && upstream == nil {
				if err := checkDialAddrAllowed(dctx, addr, localAddrs, controlHosts); err != nil {
					return nil, err
				}
			}
			return dialer.DialContext(dctx, network, addr)
		},
	}
	if upstream != nil {
		transport.Proxy = http.ProxyURL(upstream)
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutMS) * time.Millisecond,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if !req.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= maxReplayRedirects {
				return fmt.Errorf("重定向次数超过上限 (%d)", maxReplayRedirects)
			}
			if !req.AllowLocal {
				if err := checkTargetAllowed(nextReq.Context(), nextReq.URL, localAddrs, controlHosts); err != nil {
					return err
				}
			}
			return nil
		},
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		if errors.Is(err, ErrLocalTargetBlocked) {
			return nil, ErrLocalTargetBlocked
		}
		return nil, err
	}
	defer resp.Body.Close()

	limited, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	elapsedMS := time.Since(start).Milliseconds()
	if err != nil {
		return nil, fmt.Errorf("读取响应正文失败: %w", err)
	}

	truncated := int64(len(limited)) > maxRespBytes
	if truncated {
		limited = limited[:maxRespBytes]
	}

	ct := resp.Header.Get("Content-Type")
	binary := isBinaryBody(ct, limited)
	bodyText := string(limited)
	if binary {
		bodyText = fmt.Sprintf("[binary %s, %d bytes]", ct, len(limited))
	}

	rawResp := formatReplayResponse(resp, bodyText, truncated)
	finalURL := targetURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	hdrs := make(map[string][]string, len(resp.Header))
	for k, vs := range resp.Header {
		cp := make([]string, len(vs))
		copy(cp, vs)
		hdrs[k] = cp
	}

	return &ReplayResult{
		Status:      resp.StatusCode,
		StatusText:  resp.Status,
		Proto:       resp.Proto,
		ElapsedMS:   elapsedMS,
		Headers:     hdrs,
		Body:        bodyText,
		BodySize:    len(limited),
		Truncated:   truncated,
		Binary:      binary,
		RawResponse: rawResp,
		FinalURL:    finalURL,
	}, nil
}

func (t *Traffic) loadFullRequest(id string) (meta ExchangeMeta, reqHead string, reqBody []byte, reqBlob string, err error) {
	var legacy string
	err = t.db.QueryRow(`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE id=?`, id).
		Scan(&meta.ID, &meta.TS, &meta.Host, &meta.Method, &meta.URLTemplate, &meta.URL, &meta.Status, &meta.ContentType, &meta.RespLen, &legacy)
	if err != nil {
		return meta, "", nil, "", err
	}
	var blob sql.NullString
	err = t.db.QueryRow(`SELECT req_head,req_body,req_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &blob)
	if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacy) != "" {
		if !filepath.IsLocal(legacy) {
			return meta, "", nil, "", errors.New("旧流量路径无效")
		}
		raw, rerr := os.ReadFile(filepath.Join(t.dir, legacy, "request.http"))
		if rerr != nil {
			return meta, "", nil, "", rerr
		}
		head, body := splitHeadBodyBytes(raw)
		return meta, head, body, "", nil
	}
	if err != nil {
		return meta, "", nil, "", err
	}
	if blob.Valid {
		reqBlob = blob.String
	}
	return meta, reqHead, reqBody, reqBlob, nil
}

func splitHeadBodyBytes(raw []byte) (string, []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[:idx+2]), raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return string(raw[:idx+1]), raw[idx+2:]
	}
	return string(raw), nil
}

func parseRawHTTPRequest(raw string) (*parsedRawRequest, error) {
	headPart, bodyPart := splitRawHeadBody(raw)
	headPart = strings.ReplaceAll(headPart, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(headPart, "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, errors.New("缺少请求起始行")
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	if len(parts) < 2 {
		return nil, fmt.Errorf("无法解析请求起始行: %q", lines[0])
	}
	method := strings.ToUpper(parts[0])
	target := parts[1]
	proto := "HTTP/1.1"
	if len(parts) >= 3 {
		proto = parts[2]
	}

	var headers [][2]string
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		headers = append(headers, [2]string{
			strings.TrimSpace(line[:colon]),
			strings.TrimSpace(line[colon+1:]),
		})
	}

	var blobRef string
	if m := blobMarkerRe.FindStringSubmatch(bodyPart); len(m) == 3 {
		blobRef = m[1]
	}

	return &parsedRawRequest{
		method:  method,
		target:  target,
		proto:   proto,
		headers: headers,
		body:    []byte(bodyPart),
		blobRef: blobRef,
	}, nil
}

func splitRawHeadBody(raw string) (string, string) {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, ""
}

func resolveReplayURL(target string, headers [][2]string, schemeOverride, hostOverride, storedURL string) (*url.URL, error) {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("%w: 无效目标 URL %q", ErrInvalidReplayRequest, target)
		}
		return u, nil
	}

	var host string
	for _, h := range headers {
		if strings.EqualFold(h[0], "host") && strings.TrimSpace(h[1]) != "" {
			host = strings.TrimSpace(h[1])
			break
		}
	}
	if host == "" {
		host = strings.TrimSpace(hostOverride)
	}

	var storedParsed *url.URL
	if storedURL != "" {
		if u, err := url.Parse(storedURL); err == nil {
			storedParsed = u
			if host == "" {
				host = u.Host
			}
		}
	}
	if host == "" {
		return nil, fmt.Errorf("%w: 缺少 Host 头或目标主机", ErrInvalidReplayRequest)
	}

	scheme := strings.ToLower(strings.TrimSpace(schemeOverride))
	if scheme == "" && storedParsed != nil && (storedParsed.Scheme == "http" || storedParsed.Scheme == "https") {
		scheme = storedParsed.Scheme
	}
	if scheme == "" {
		if strings.HasSuffix(host, ":80") {
			scheme = "http"
		} else {
			scheme = "https"
		}
	}

	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	u, err := url.Parse(scheme + "://" + host + target)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: 无法构造目标 URL", ErrInvalidReplayRequest)
	}
	return u, nil
}

func formatReplayResponse(resp *http.Response, body string, truncated bool) string {
	var b strings.Builder
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	statusText := strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode))
	statusText = strings.TrimSpace(statusText)
	if statusText != "" {
		fmt.Fprintf(&b, "%s %d %s\n", proto, resp.StatusCode, statusText)
	} else {
		fmt.Fprintf(&b, "%s %d\n", proto, resp.StatusCode)
	}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteByte('\n')
	b.WriteString(body)
	if truncated {
		b.WriteString("\n…[truncated: 超过单次重放响应大小上限]")
	}
	return b.String()
}

func localInterfaceIPs() map[string]struct{} {
	out := map[string]struct{}{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			out[ip.String()] = struct{}{}
		}
	}
	return out
}

func normalizeControlHosts(hosts []string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		out[h] = struct{}{}
		if hn, _, err := net.SplitHostPort(h); err == nil && hn != "" {
			out[strings.ToLower(hn)] = struct{}{}
		}
	}
	return out
}

func isLocalOrControlHost(host string, localIPs, controlHosts map[string]struct{}) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return true
	}
	if _, ok := controlHosts[h]; ok {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isBlockedIP(ip, localIPs)
	}
	return false
}

func isBlockedIP(ip net.IP, localIPs map[string]struct{}) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if _, ok := localIPs[ip.String()]; ok {
		return true
	}
	return false
}

func checkTargetAllowed(ctx context.Context, u *url.URL, localIPs, controlHosts map[string]struct{}) error {
	hostPort := strings.ToLower(strings.TrimSpace(u.Host))
	if _, ok := controlHosts[hostPort]; ok {
		return ErrLocalTargetBlocked
	}
	hostname := u.Hostname()
	if isLocalOrControlHost(hostname, localIPs, controlHosts) {
		return ErrLocalTargetBlocked
	}
	if ip := net.ParseIP(hostname); ip != nil {
		if isBlockedIP(ip, localIPs) {
			return ErrLocalTargetBlocked
		}
		return nil
	}
	// Resolve hostname to catch DNS records pointing to loopback/local IPs.
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(rctx, hostname)
	if err == nil {
		for _, ipAddr := range ips {
			if isBlockedIP(ipAddr.IP, localIPs) {
				return ErrLocalTargetBlocked
			}
		}
	}
	return nil
}

func checkDialAddrAllowed(ctx context.Context, addr string, localIPs, controlHosts map[string]struct{}) error {
	if _, ok := controlHosts[strings.ToLower(strings.TrimSpace(addr))]; ok {
		return ErrLocalTargetBlocked
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if isLocalOrControlHost(host, localIPs, controlHosts) {
		return ErrLocalTargetBlocked
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip, localIPs) {
			return ErrLocalTargetBlocked
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return err
	}
	for _, ipAddr := range ips {
		if isBlockedIP(ipAddr.IP, localIPs) {
			return ErrLocalTargetBlocked
		}
	}
	return nil
}

// writeJSONStringReader streams the bytes from r as a JSON string literal
// (including surrounding quotes) directly into w without buffering the entire
// payload in memory. Invalid UTF-8 sequences are replaced with U+FFFD.
func writeJSONStringReader(w *bufio.Writer, r io.Reader) error {
	if err := w.WriteByte('"'); err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	var carry []byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if len(carry) > 0 {
				chunk = append(carry, chunk...)
				carry = nil
			}
			// Keep up to 3 trailing bytes if they form an incomplete UTF-8 rune
			// and we haven't reached EOF yet.
			if rerr == nil {
				tail := trailingIncompleteUTF8(chunk)
				if tail > 0 {
					carry = append([]byte(nil), chunk[len(chunk)-tail:]...)
					chunk = chunk[:len(chunk)-tail]
				}
			}
			if err := writeJSONEscapedChunk(w, chunk); err != nil {
				return err
			}
		}
		if errors.Is(rerr, io.EOF) {
			if len(carry) > 0 {
				if err := writeJSONEscapedChunk(w, carry); err != nil {
					return err
				}
			}
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return w.WriteByte('"')
}

func trailingIncompleteUTF8(b []byte) int {
	n := len(b)
	for i := 1; i <= 3 && i <= n; i++ {
		c := b[n-i]
		if c < 0x80 {
			return 0
		}
		if c >= 0xC0 {
			if !utf8.FullRune(b[n-i:]) {
				return i
			}
			return 0
		}
	}
	return 0
}

func writeJSONEscapedChunk(w *bufio.Writer, b []byte) error {
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			if _, err := w.WriteString(`\ufffd`); err != nil {
				return err
			}
			b = b[1:]
			continue
		}
		switch r {
		case '"':
			if _, err := w.WriteString(`\"`); err != nil {
				return err
			}
		case '\\':
			if _, err := w.WriteString(`\\`); err != nil {
				return err
			}
		case '\b':
			if _, err := w.WriteString(`\b`); err != nil {
				return err
			}
		case '\f':
			if _, err := w.WriteString(`\f`); err != nil {
				return err
			}
		case '\n':
			if _, err := w.WriteString(`\n`); err != nil {
				return err
			}
		case '\r':
			if _, err := w.WriteString(`\r`); err != nil {
				return err
			}
		case '\t':
			if _, err := w.WriteString(`\t`); err != nil {
				return err
			}
		default:
			if r < 0x20 {
				if _, err := fmt.Fprintf(w, `\u%04x`, r); err != nil {
					return err
				}
			} else if _, err := w.Write(b[:size]); err != nil {
				return err
			}
		}
		b = b[size:]
	}
	return nil
}
