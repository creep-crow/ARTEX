package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

const (
	maxRepeaterJSONBodyBytes    = 6 << 20 // 6 MiB JSON payload cap
	maxRepeaterRequestBodyBytes = 4 << 20 // 4 MiB replayed HTTP request body cap
	maxRepeaterResponseBytes    = 4 << 20 // 4 MiB replayed HTTP response body cap
	maxRepeaterImportBodyBytes  = 1 << 20 // 1 MiB reassembled body when loading into editor
	repeaterRequestTimeout      = 30 * time.Second
	maxRepeaterRedirects        = 10
)

type repeaterTabRequest struct {
	Name              *string `json:"name"`
	Method            *string `json:"method"`
	Scheme            *string `json:"scheme"`
	Host              *string `json:"host"`
	Port              *int    `json:"port"`
	RawRequest        *string `json:"raw_request"`
	TLSVerify         *bool   `json:"tls_verify"`
	FollowRedirects   *bool   `json:"follow_redirects"`
	AutoContentLength *bool   `json:"auto_content_length"`
	RecordTraffic     *bool   `json:"record_traffic"`
	Position          *int    `json:"position"`
}

type repeaterSendRequest struct {
	Scheme               string `json:"scheme"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	RawRequest           string `json:"raw_request"`
	TLSVerify            *bool  `json:"tls_verify"`
	FollowRedirects      *bool  `json:"follow_redirects"`
	AutoContentLength    *bool  `json:"auto_content_length"`
	RecordTraffic        *bool  `json:"record_traffic"`
	ConfirmPrivateTarget bool   `json:"confirm_private_target"`
	Reason               string `json:"reason"`
}

type parsedRawHTTPRequest struct {
	Method        string
	Target        string
	Proto         string
	Headers       http.Header
	HeaderOrder   []string
	HostHeader    string
	Body          []byte
	NormalizedRaw string
	HeadText      string
}

func decodeRepeaterJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRepeaterJSONBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大（上限 6 MiB）")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	if err := json.Unmarshal(body, dst); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体 JSON 格式无效: "+err.Error())
		return false
	}
	return true
}

func writeRepeaterErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrRepeaterTabInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrRepeaterTabNotFound):
		writeErr(w, http.StatusNotFound, "重放会话不存在")
	case errors.Is(err, db.ErrRepeaterTabLimit):
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("重放会话数量已达上限（最多 %d 个）", db.MaxRepeaterTabsPerOwner))
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func parseRepeaterIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

func formatTargetHostPort(scheme, host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	defaultPort := 443
	if scheme == "http" {
		defaultPort = 80
	}
	if port <= 0 || port == defaultPort {
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// parseRawHTTPRequest parses a raw HTTP/1.x request string (supporting both CRLF
// and LF line endings), validates its syntax, optionally recalculates
// Content-Length, and ensures a Host header is present.
func parseRawHTTPRequest(raw, defaultHost string, autoContentLength bool) (*parsedRawHTTPRequest, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("原始 HTTP 请求不能为空")
	}

	// Split head and body on the first blank line (\r\n\r\n or \n\n).
	var headPart, bodyPart string
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		headPart = raw[:idx]
		bodyPart = raw[idx+4:]
	} else if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		headPart = raw[:idx]
		bodyPart = raw[idx+2:]
	} else {
		headPart = raw
		bodyPart = ""
	}

	if int64(len(bodyPart)) > maxRepeaterRequestBodyBytes {
		return nil, fmt.Errorf("请求体大小超出上限（最大 %d 字节）", maxRepeaterRequestBodyBytes)
	}

	headLines := strings.Split(strings.ReplaceAll(headPart, "\r\n", "\n"), "\n")
	if len(headLines) == 0 || strings.TrimSpace(headLines[0]) == "" {
		return nil, errors.New("缺少 HTTP 请求行（例如: GET /path HTTP/1.1）")
	}

	reqLineParts := strings.Fields(headLines[0])
	if len(reqLineParts) < 2 || len(reqLineParts) > 3 {
		return nil, fmt.Errorf("HTTP 请求行格式无效: %q（期望: METHOD /path HTTP/1.1）", headLines[0])
	}
	method := strings.ToUpper(strings.TrimSpace(reqLineParts[0]))
	if !isValidHTTPMethod(method) {
		return nil, fmt.Errorf("无效的 HTTP 方法: %q", method)
	}
	target := strings.TrimSpace(reqLineParts[1])
	if target == "" {
		return nil, errors.New("请求路径不能为空")
	}
	proto := "HTTP/1.1"
	if len(reqLineParts) == 3 {
		proto = strings.ToUpper(strings.TrimSpace(reqLineParts[2]))
		if !strings.HasPrefix(proto, "HTTP/") {
			return nil, fmt.Errorf("无效的 HTTP 协议版本: %q", reqLineParts[2])
		}
	}

	headers := make(http.Header)
	type rawHeaderPair struct {
		key string
		val string
	}
	orderedPairs := make([]rawHeaderPair, 0, len(headLines))
	var hostHeader string
	hasContentLength := false

	for i := 1; i < len(headLines); i++ {
		line := headLines[i]
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, fmt.Errorf("第 %d 行请求头格式无效（缺少冒号）: %q", i+1, line)
		}
		k := strings.TrimSpace(line[:colon])
		if k == "" || strings.ContainsAny(k, " \t\r\n") {
			return nil, fmt.Errorf("第 %d 行请求头名称无效: %q", i+1, k)
		}
		v := strings.TrimSpace(line[colon+1:])
		if strings.EqualFold(k, "Host") {
			hostHeader = v
			orderedPairs = append(orderedPairs, rawHeaderPair{key: "Host", val: v})
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			hasContentLength = true
			if autoContentLength {
				continue
			}
		}
		headers.Add(k, v)
		orderedPairs = append(orderedPairs, rawHeaderPair{key: k, val: v})
	}

	if hostHeader == "" && strings.TrimSpace(defaultHost) != "" {
		hostHeader = strings.TrimSpace(defaultHost)
		orderedPairs = append([]rawHeaderPair{{key: "Host", val: hostHeader}}, orderedPairs...)
	}

	bodyBytes := []byte(bodyPart)
	if autoContentLength {
		if len(bodyBytes) > 0 || hasContentLength {
			cl := strconv.Itoa(len(bodyBytes))
			headers.Set("Content-Length", cl)
			orderedPairs = append(orderedPairs, rawHeaderPair{key: "Content-Length", val: cl})
		}
	}

	var headBuf strings.Builder
	fmt.Fprintf(&headBuf, "%s %s %s\r\n", method, target, proto)
	for _, p := range orderedPairs {
		fmt.Fprintf(&headBuf, "%s: %s\r\n", p.key, p.val)
	}
	headText := strings.TrimRight(headBuf.String(), "\r\n")

	var normBuf strings.Builder
	normBuf.WriteString(headText)
	normBuf.WriteString("\r\n\r\n")
	if len(bodyBytes) > 0 {
		normBuf.Write(bodyBytes)
	}

	return &parsedRawHTTPRequest{
		Method:        method,
		Target:        target,
		Proto:         proto,
		Headers:       headers,
		HostHeader:    hostHeader,
		Body:          bodyBytes,
		NormalizedRaw: normBuf.String(),
		HeadText:      headText,
	}, nil
}

func isValidHTTPMethod(m string) bool {
	if m == "" || len(m) > 24 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func parseTargetFromURL(rawURL, fallbackHost string) (scheme, host string, port int) {
	scheme = "https"
	port = 443
	host = strings.TrimSpace(fallbackHost)
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
		if strings.EqualFold(u.Scheme, "http") {
			scheme = "http"
			port = 80
		} else if strings.EqualFold(u.Scheme, "https") {
			scheme = "https"
			port = 443
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			if n, perr := strconv.Atoi(p); perr == nil && n >= 1 && n <= 65535 {
				port = n
			}
		}
		return scheme, host, port
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, perr := strconv.Atoi(p); perr == nil && n >= 1 && n <= 65535 {
			port = n
		}
	}
	return scheme, host, port
}

func ensureHostHeader(raw, hostHeader string) string {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(hostHeader) == "" {
		return raw
	}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			first = false
			continue
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "host:") {
			return raw
		}
	}
	nl := "\n"
	if strings.Contains(raw, "\r\n") {
		nl = "\r\n"
	}
	idx := strings.Index(raw, nl)
	if idx < 0 {
		return raw + nl + "Host: " + hostHeader
	}
	return raw[:idx+len(nl)] + "Host: " + hostHeader + nl + raw[idx+len(nl):]
}

// targetSafetyResult classifies a replay target against global asset intercept
// blocklists and SSRF/private-network rules.
type targetSafetyResult struct {
	HardBlocked          bool
	RequiresConfirmation bool
	Reason               string
}

type repeaterDialSafetyError struct {
	HardBlocked          bool
	RequiresConfirmation bool
	Reason               string
}

func (e *repeaterDialSafetyError) Error() string {
	return e.Reason
}

func parseRepeaterIP(host string) (netip.Addr, bool) {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func validateRepeaterAddr(addr netip.Addr) error {
	return validateRemoteIP(addr.WithZone("").Unmap().AsSlice())
}

func (s *Server) lookupRepeaterIPs(ctx context.Context, host string) ([]net.IPAddr, error) {
	if s != nil && s.repeaterLookupIPAddr != nil {
		return s.repeaterLookupIPAddr(ctx, host)
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func (s *Server) listRepeaterInterceptRules() []db.AssetInterceptRule {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	rules, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil
	}
	return rules
}

// repeaterDialControl is a net.Dialer.Control hook that validates the final
// socket destination IP right before connect(2), including IPv4-mapped IPv6
// addresses and IPv6 zone IDs, as defense-in-depth against DNS rebinding.
func repeaterDialControl(confirmPrivate bool, interceptRules []db.AssetInterceptRule) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		addr, ok := parseRepeaterIP(host)
		if !ok {
			return &repeaterDialSafetyError{
				HardBlocked: true,
				Reason:      fmt.Sprintf("重放拨号目标地址无效: %q", host),
			}
		}
		if len(interceptRules) > 0 {
			if hit, matched, matchedRule := db.MatchAssetInterceptRules(interceptRules, nil, []string{addr.String()}, nil); matchedRule {
				return &repeaterDialSafetyError{
					HardBlocked: true,
					Reason:      fmt.Sprintf("目标 IP %q 命中全局资产拦截规则 #%d（%s: %s），已禁止重放", matched, hit.ID, hit.Kind, hit.Pattern),
				}
			}
		}
		if !confirmPrivate {
			if verr := validateRepeaterAddr(addr); verr != nil {
				return &repeaterDialSafetyError{
					RequiresConfirmation: true,
					Reason:               fmt.Sprintf("目标拨号地址 %s 属于受保护网段：%v；请确认目标已获授权后再重放", addr, verr),
				}
			}
		}
		return nil
	}
}

// newRepeaterDialContext resolves the target hostname once per connection,
// validates every resolved IP (including IPv4-mapped IPv6) against global
// intercept rules and private/loopback/link-local/cloud-metadata ranges, and
// pins the validated literal IP when dialing through a net.Dialer equipped with
// repeaterDialControl.
func (s *Server) newRepeaterDialContext(confirmPrivate bool, interceptRules []db.AssetInterceptRule) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   repeaterDialControl(confirmPrivate, interceptRules),
	}
	return func(dctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if cleanHost == "" {
			return nil, &repeaterDialSafetyError{HardBlocked: true, Reason: "目标主机不能为空"}
		}

		var resolved []netip.Addr
		if addr, ok := parseRepeaterIP(cleanHost); ok {
			resolved = []netip.Addr{addr}
		} else {
			if !confirmPrivate && (blockedRemoteHosts[cleanHost] || strings.HasSuffix(cleanHost, ".localhost") || strings.HasSuffix(cleanHost, ".internal")) {
				return nil, &repeaterDialSafetyError{
					RequiresConfirmation: true,
					Reason:               fmt.Sprintf("目标主机 %q 属于本地、内网或云元数据地址；请确认目标已获授权后再重放", cleanHost),
				}
			}
			ipAddrs, lerr := s.lookupRepeaterIPs(dctx, cleanHost)
			if lerr != nil {
				return nil, fmt.Errorf("DNS 解析失败 (%s): %w", cleanHost, lerr)
			}
			if len(ipAddrs) == 0 {
				return nil, fmt.Errorf("DNS 未返回任何 IP (%s)", cleanHost)
			}
			resolved = make([]netip.Addr, 0, len(ipAddrs))
			for _, ipAddr := range ipAddrs {
				addr, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					return nil, fmt.Errorf("DNS 返回无效 IP (%s): %v", cleanHost, ipAddr.IP)
				}
				resolved = append(resolved, addr.WithZone("").Unmap())
			}
		}

		if len(interceptRules) > 0 {
			ipStrings := make([]string, 0, len(resolved))
			for _, addr := range resolved {
				ipStrings = append(ipStrings, addr.String())
			}
			if hit, matched, ok := db.MatchAssetInterceptRules(interceptRules, nil, ipStrings, nil); ok {
				return nil, &repeaterDialSafetyError{
					HardBlocked: true,
					Reason:      fmt.Sprintf("目标 %q 解析到命中全局资产拦截规则 #%d（%s: %s）的 IP %q，已禁止重放", cleanHost, hit.ID, hit.Kind, hit.Pattern, matched),
				}
			}
		}
		if !confirmPrivate {
			for _, addr := range resolved {
				if verr := validateRepeaterAddr(addr); verr != nil {
					return nil, &repeaterDialSafetyError{
						RequiresConfirmation: true,
						Reason:               fmt.Sprintf("目标 %q 拨号时解析到受保护网段 IP（%s）：%v；请确认目标已获授权后再重放", cleanHost, addr, verr),
					}
				}
			}
		}

		var lastErr error
		for _, addr := range resolved {
			pinnedAddr := net.JoinHostPort(addr.String(), port)
			var conn net.Conn
			if s != nil && s.repeaterDialAddressHook != nil {
				conn, err = s.repeaterDialAddressHook(dctx, network, pinnedAddr, dialer.DialContext)
			} else {
				conn, err = dialer.DialContext(dctx, network, pinnedAddr)
			}
			if err == nil {
				return conn, nil
			}
			var safetyErr *repeaterDialSafetyError
			if errors.As(err, &safetyErr) {
				return nil, err
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func (s *Server) checkRepeaterTargetSafety(ctx context.Context, targetURL *url.URL, confirmPrivate bool) targetSafetyResult {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetURL.Hostname()), "."))
	if host == "" {
		return targetSafetyResult{HardBlocked: true, Reason: "目标主机不能为空"}
	}

	rules := s.listRepeaterInterceptRules()
	parsedIP, isIP := parseRepeaterIP(host)

	// 1. Enforce global asset intercept rules (hard block).
	if len(rules) > 0 {
		var domains, ips []string
		if isIP {
			ips = []string{parsedIP.String()}
		} else {
			domains = []string{host}
		}
		if hit, matched, ok := db.MatchAssetInterceptRules(rules, domains, ips, []string{targetURL.String()}); ok {
			return targetSafetyResult{
				HardBlocked: true,
				Reason:      fmt.Sprintf("目标 %q 命中全局资产拦截规则 #%d（%s: %s），已禁止重放", matched, hit.ID, hit.Kind, hit.Pattern),
			}
		}
	}

	// 2. Check private/loopback/link-local/cloud-metadata hosts (matching assets_import_parser.go).
	var warning string
	if blockedRemoteHosts[host] || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
		warning = fmt.Sprintf("目标主机 %q 属于本地、内网或云元数据地址", host)
	} else if isIP {
		if err := validateRepeaterAddr(parsedIP); err != nil {
			warning = fmt.Sprintf("目标 %q 属于受保护网段：%v", host, err)
		}
	} else if ips, err := s.lookupRepeaterIPs(ctx, host); err == nil {
		if len(rules) > 0 && len(ips) > 0 {
			ipStrings := make([]string, 0, len(ips))
			for _, ipAddr := range ips {
				if addr, ok := netip.AddrFromSlice(ipAddr.IP); ok {
					ipStrings = append(ipStrings, addr.WithZone("").Unmap().String())
				}
			}
			if hit, matched, ok := db.MatchAssetInterceptRules(rules, nil, ipStrings, nil); ok {
				return targetSafetyResult{
					HardBlocked: true,
					Reason:      fmt.Sprintf("目标 %q 解析到命中全局资产拦截规则 #%d（%s: %s）的 IP %q，已禁止重放", host, hit.ID, hit.Kind, hit.Pattern, matched),
				}
			}
		}
		for _, ipAddr := range ips {
			if addr, ok := netip.AddrFromSlice(ipAddr.IP); ok {
				unmapped := addr.WithZone("").Unmap()
				if verr := validateRepeaterAddr(unmapped); verr != nil {
					warning = fmt.Sprintf("目标 %q 解析到受保护网段 IP（%s）：%v", host, unmapped.String(), verr)
					break
				}
			}
		}
	}

	if warning != "" && !confirmPrivate {
		return targetSafetyResult{
			RequiresConfirmation: true,
			Reason:               warning + "；请确认目标已获授权后再重放",
		}
	}
	return targetSafetyResult{}
}

func (s *Server) recordRepeaterAudit(ctx context.Context, r *http.Request, tabID int64, action, reason string, snapshot map[string]any) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	in := s.auditInput(r, reason)
	rawSnap, err := json.Marshal(snapshot)
	if err != nil {
		return
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		log.Printf("[repeater] begin audit tx failed: %v", err)
		return
	}
	defer tx.Rollback()
	if _, err := s.m.pg.InsertGovernanceAuditEventTx(ctx, tx, db.GovernanceAuditEvent{
		ResourceType:  "traffic_repeater",
		ResourceID:    strconv.FormatInt(tabID, 10),
		Action:        action,
		Actor:         in.Actor,
		ActorRole:     in.ActorRole,
		Reason:        in.Reason,
		AfterSnapshot: rawSnap,
	}); err != nil {
		log.Printf("[repeater] insert audit event failed: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("[repeater] commit audit tx failed: %v", err)
	}
}

func formatRawHTTPResponse(resp *http.Response, body []byte, truncated bool) (raw string, headText string) {
	var headBuf strings.Builder
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	statusText := strings.TrimSpace(resp.Status)
	if statusText == "" {
		statusText = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	fmt.Fprintf(&headBuf, "%s %s\r\n", proto, statusText)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	// Deterministic header ordering.
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			fmt.Fprintf(&headBuf, "%s: %s\r\n", k, v)
		}
	}
	headText = strings.TrimRight(headBuf.String(), "\r\n")

	var full strings.Builder
	full.WriteString(headText)
	full.WriteString("\r\n\r\n")
	if len(body) > 0 {
		full.Write(body)
	}
	if truncated {
		fmt.Fprintf(&full, "\n…[响应正文超过 %d 字节上限，已截断]", maxRepeaterResponseBytes)
	}
	return full.String(), headText
}

func splitRawHTTPPacket(raw string) (head string, body []byte, contentType string) {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		head = raw[:idx]
		body = []byte(raw[idx+4:])
	} else if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		head = raw[:idx]
		body = []byte(raw[idx+2:])
	} else {
		head = raw
		body = nil
	}
	// Extract Content-Type from header block if present.
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.ReplaceAll(head, "\r\n", "\n") + "\n\n")))
	if _, err := tp.ReadLine(); err == nil {
		if hdr, err := tp.ReadMIMEHeader(); err == nil {
			contentType = hdr.Get("Content-Type")
		}
	}
	return head, body, contentType
}

// ---- HTTP Handlers ----

func (s *Server) listRepeaterTabs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tabs, err := pg.ListRepeaterTabs(requestAuthSubject(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tabs": tabs})
}

func (s *Server) createRepeaterTab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req repeaterTabRequest
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}
	in := db.RepeaterTabInput{
		Owner:             requestAuthSubject(r),
		TLSVerify:         req.TLSVerify,
		FollowRedirects:   req.FollowRedirects,
		AutoContentLength: req.AutoContentLength,
		RecordTraffic:     req.RecordTraffic,
	}
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.Method != nil {
		in.Method = *req.Method
	}
	if req.Scheme != nil {
		in.Scheme = *req.Scheme
	}
	if req.Host != nil {
		in.Host = *req.Host
	}
	if req.Port != nil {
		in.Port = *req.Port
	}
	if req.RawRequest != nil {
		in.RawRequest = *req.RawRequest
	} else {
		in.RawRequest = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ARTEX-Repeater/1.0\r\nAccept: */*\r\n\r\n"
		if in.Host == "" {
			in.Host = "example.com"
		}
	}
	tab, err := pg.CreateRepeaterTab(in)
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tab)
}

func (s *Server) updateRepeaterTab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	var req repeaterTabRequest
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}
	tab, err := pg.UpdateRepeaterTab(id, requestAuthSubject(r), db.RepeaterTabPatch{
		Name:              req.Name,
		Method:            req.Method,
		Scheme:            req.Scheme,
		Host:              req.Host,
		Port:              req.Port,
		RawRequest:        req.RawRequest,
		TLSVerify:         req.TLSVerify,
		FollowRedirects:   req.FollowRedirects,
		AutoContentLength: req.AutoContentLength,
		RecordTraffic:     req.RecordTraffic,
		Position:          req.Position,
	})
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tab)
}

func (s *Server) duplicateRepeaterTab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	tab, err := pg.DuplicateRepeaterTab(id, requestAuthSubject(r))
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tab)
}

func (s *Server) deleteRepeaterTab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	deleted, err := pg.DeleteRepeaterTab(id, requestAuthSubject(r))
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "重放会话不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": 1})
}

func (s *Server) listRepeaterHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	limit := db.DefaultRepeaterHistoryLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	}
	entries, err := pg.ListRepeaterHistory(id, requestAuthSubject(r), limit)
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"history": entries})
}

func (s *Server) createRepeaterTabFromTraffic(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusNotFound, "traffic disabled")
		return
	}
	var req struct {
		TrafficID string `json:"traffic_id"`
		Name      string `json:"name"`
	}
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}
	trafficID := strings.TrimSpace(req.TrafficID)
	if trafficID == "" {
		writeErr(w, http.StatusBadRequest, "missing traffic_id")
		return
	}
	reassembled, err := tr.GetReassembledRequest(trafficID, maxRepeaterImportBodyBytes)
	if err != nil {
		writeErr(w, http.StatusNotFound, "未找到对应的流量记录: "+err.Error())
		return
	}
	scheme, host, port := parseTargetFromURL(reassembled.URL, reassembled.Host)
	hostHeader := formatTargetHostPort(scheme, host, port)
	rawReq := ensureHostHeader(reassembled.Raw, hostHeader)

	name := strings.TrimSpace(req.Name)
	if name == "" {
		if u, uerr := url.Parse(reassembled.URL); uerr == nil && u.Path != "" {
			name = u.Path
		} else {
			name = host
		}
	}

	tab, err := pg.CreateRepeaterTab(db.RepeaterTabInput{
		Owner:           requestAuthSubject(r),
		Name:            name,
		Method:          reassembled.Method,
		Scheme:          scheme,
		Host:            host,
		Port:            port,
		RawRequest:      rawReq,
		SourceTrafficID: trafficID,
	})
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"tab":       tab,
		"truncated": reassembled.Truncated,
	})
}

func (s *Server) createRepeaterTabFromEvidence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		FindingID int64  `json:"finding_id,string"`
		BindingID int64  `json:"binding_id,string"`
		Name      string `json:"name"`
	}
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}
	if req.FindingID <= 0 || req.BindingID <= 0 {
		writeErr(w, http.StatusBadRequest, "finding_id 与 binding_id 不能为空")
		return
	}
	binding, err := s.evidenceStore().Binding(r.Context(), req.FindingID, req.BindingID)
	if err != nil {
		evidenceError(w, err)
		return
	}
	snap := binding.Snapshot
	var bodyBytes []byte
	truncated := false
	if snap.ReqLen > 0 {
		f, _, berr := s.evidenceStore().OpenBody(snap, "request")
		if berr == nil {
			defer f.Close()
			limited, rerr := io.ReadAll(io.LimitReader(f, maxRepeaterImportBodyBytes+1))
			if rerr == nil {
				if int64(len(limited)) > maxRepeaterImportBodyBytes {
					bodyBytes = limited[:maxRepeaterImportBodyBytes]
					truncated = true
				} else {
					bodyBytes = limited
				}
			}
		}
	}
	scheme, host, port := parseTargetFromURL(snap.URL, "")
	hostHeader := formatTargetHostPort(scheme, host, port)

	var rawBuf strings.Builder
	rawBuf.WriteString(strings.TrimRight(snap.ReqHead, "\r\n"))
	rawBuf.WriteString("\r\n\r\n")
	if len(bodyBytes) > 0 {
		rawBuf.Write(bodyBytes)
	}
	rawReq := ensureHostHeader(rawBuf.String(), hostHeader)

	name := strings.TrimSpace(req.Name)
	if name == "" {
		if u, uerr := url.Parse(snap.URL); uerr == nil && u.Path != "" {
			name = u.Path
		} else {
			name = fmt.Sprintf("漏洞 #%d 证据 #%d", req.FindingID, req.BindingID)
		}
	}
	fID := req.FindingID
	bID := req.BindingID
	tab, err := pg.CreateRepeaterTab(db.RepeaterTabInput{
		Owner:           requestAuthSubject(r),
		Name:            name,
		Method:          snap.Method,
		Scheme:          scheme,
		Host:            host,
		Port:            port,
		RawRequest:      rawReq,
		SourceTrafficID: snap.SourceTrafficID,
		SourceFindingID: &fID,
		SourceBindingID: &bID,
	})
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"tab":       tab,
		"truncated": truncated,
	})
}

func (s *Server) sendRepeaterTab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tabID, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	owner := requestAuthSubject(r)
	tab, err := pg.GetRepeaterTab(tabID, owner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tab == nil {
		writeErr(w, http.StatusNotFound, "重放会话不存在")
		return
	}

	var req repeaterSendRequest
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}

	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = tab.Scheme
	}
	if scheme != "http" && scheme != "https" {
		writeErr(w, http.StatusBadRequest, "协议仅支持 http 或 https")
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = tab.Host
	}
	if host == "" {
		writeErr(w, http.StatusBadRequest, "目标主机不能为空")
		return
	}
	port := req.Port
	if port == 0 {
		port = tab.Port
	}
	if port == 0 {
		if scheme == "http" {
			port = 80
		} else {
			port = 443
		}
	}
	if port < 1 || port > 65535 {
		writeErr(w, http.StatusBadRequest, "端口必须在 1-65535 之间")
		return
	}

	rawReq := req.RawRequest
	if rawReq == "" {
		rawReq = tab.RawRequest
	}
	tlsVerify := tab.TLSVerify
	if req.TLSVerify != nil {
		tlsVerify = *req.TLSVerify
	}
	followRedirects := tab.FollowRedirects
	if req.FollowRedirects != nil {
		followRedirects = *req.FollowRedirects
	}
	autoContentLength := tab.AutoContentLength
	if req.AutoContentLength != nil {
		autoContentLength = *req.AutoContentLength
	}
	recordTraffic := tab.RecordTraffic
	if req.RecordTraffic != nil {
		recordTraffic = *req.RecordTraffic
	}

	defaultHostHeader := formatTargetHostPort(scheme, host, port)
	parsed, err := parseRawHTTPRequest(rawReq, defaultHostHeader, autoContentLength)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Build target URL.
	var targetURL *url.URL
	if strings.HasPrefix(parsed.Target, "http://") || strings.HasPrefix(parsed.Target, "https://") {
		u, uerr := url.Parse(parsed.Target)
		if uerr != nil {
			writeErr(w, http.StatusBadRequest, "请求目标 URL 无效: "+uerr.Error())
			return
		}
		u.Scheme = scheme
		u.Host = defaultHostHeader
		targetURL = u
	} else {
		pathPart := parsed.Target
		if !strings.HasPrefix(pathPart, "/") && pathPart != "*" {
			pathPart = "/" + pathPart
		}
		u, uerr := url.Parse(fmt.Sprintf("%s://%s%s", scheme, defaultHostHeader, pathPart))
		if uerr != nil {
			writeErr(w, http.StatusBadRequest, "构造目标 URL 失败: "+uerr.Error())
			return
		}
		targetURL = u
	}

	// Persist latest edited tab state before sending so work is not lost.
	_, _ = pg.UpdateRepeaterTab(tabID, owner, db.RepeaterTabPatch{
		Method:            &parsed.Method,
		Scheme:            &scheme,
		Host:              &host,
		Port:              &port,
		RawRequest:        &parsed.NormalizedRaw,
		TLSVerify:         &tlsVerify,
		FollowRedirects:   &followRedirects,
		AutoContentLength: &autoContentLength,
		RecordTraffic:     &recordTraffic,
	})

	// Enforce target safety (global blocklist + private/internal confirmation).
	safety := s.checkRepeaterTargetSafety(r.Context(), targetURL, req.ConfirmPrivateTarget)
	if safety.HardBlocked {
		s.recordRepeaterAudit(r.Context(), r, tabID, "replay_blocked", safety.Reason, map[string]any{
			"method": parsed.Method,
			"scheme": scheme,
			"host":   host,
			"port":   port,
			"path":   targetURL.Path,
			"reason": safety.Reason,
		})
		writeErr(w, http.StatusForbidden, safety.Reason)
		return
	}
	if safety.RequiresConfirmation {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":                 safety.Reason,
			"requires_confirmation": true,
			"warning":               safety.Reason,
		})
		return
	}

	// Build outbound HTTP client respecting upstream proxy, TLS verify, and redirects.
	var proxyFunc func(*http.Request) (*url.URL, error)
	tr := s.m.Traffic()
	if tr != nil {
		if up := tr.UpstreamProxy(); up != nil {
			proxyFunc = http.ProxyURL(up)
		}
	}

	interceptRules := s.listRepeaterInterceptRules()
	var dialContext func(ctx context.Context, network, address string) (net.Conn, error)
	if proxyFunc != nil {
		// When routing through an explicit admin-configured upstream egress proxy,
		// DialContext connects to the proxy itself rather than the target host.
		dialContext = (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	} else {
		dialContext = s.newRepeaterDialContext(req.ConfirmPrivateTarget, interceptRules)
	}

	transport := &http.Transport{
		Proxy:       proxyFunc,
		DialContext: dialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !tlsVerify, //nolint:gosec // explicit operator toggle for security testing targets
		},
		DisableCompression: true, // preserve raw wire response headers/body accurately
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   repeaterRequestTimeout,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if !followRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= maxRepeaterRedirects {
				return fmt.Errorf("重定向次数超过上限 (%d)", maxRepeaterRedirects)
			}
			redirectSafety := s.checkRepeaterTargetSafety(nextReq.Context(), nextReq.URL, req.ConfirmPrivateTarget)
			if redirectSafety.HardBlocked {
				return &repeaterDialSafetyError{HardBlocked: true, Reason: redirectSafety.Reason}
			}
			if redirectSafety.RequiresConfirmation {
				return &repeaterDialSafetyError{RequiresConfirmation: true, Reason: redirectSafety.Reason}
			}
			return nil
		},
	}

	outReq, err := http.NewRequestWithContext(r.Context(), parsed.Method, targetURL.String(), bytes.NewReader(parsed.Body))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "创建 HTTP 请求失败: "+err.Error())
		return
	}
	outReq.Header = parsed.Headers.Clone()
	if parsed.HostHeader != "" {
		outReq.Host = parsed.HostHeader
	}
	outReq.ContentLength = int64(len(parsed.Body))

	start := time.Now()
	resp, err := client.Do(outReq)
	latencyMs := time.Since(start).Milliseconds()

	if err != nil {
		var safetyErr *repeaterDialSafetyError
		if errors.As(err, &safetyErr) {
			s.recordRepeaterAudit(r.Context(), r, tabID, "replay_blocked", safetyErr.Reason, map[string]any{
				"method":                 parsed.Method,
				"scheme":                 scheme,
				"host":                   host,
				"port":                   port,
				"path":                   targetURL.Path,
				"confirm_private_target": req.ConfirmPrivateTarget,
				"reason":                 safetyErr.Reason,
			})
			if safetyErr.HardBlocked {
				writeErr(w, http.StatusForbidden, safetyErr.Reason)
				return
			}
			if safetyErr.RequiresConfirmation {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":                 safetyErr.Reason,
					"requires_confirmation": true,
					"warning":               safetyErr.Reason,
				})
				return
			}
		}
		errMsg := err.Error()
		entry, _ := pg.AppendRepeaterHistory(r.Context(), db.RepeaterHistoryInput{
			TabID:      tabID,
			Owner:      owner,
			Scheme:     scheme,
			Host:       host,
			Port:       port,
			Method:     parsed.Method,
			URL:        targetURL.String(),
			RawRequest: parsed.NormalizedRaw,
			LatencyMs:  latencyMs,
			ReqBytes:   int64(len(parsed.NormalizedRaw)),
			Error:      errMsg,
		})
		s.recordRepeaterAudit(r.Context(), r, tabID, "replay_error", req.Reason, map[string]any{
			"method":                 parsed.Method,
			"scheme":                 scheme,
			"host":                   host,
			"port":                   port,
			"path":                   targetURL.Path,
			"latency_ms":             latencyMs,
			"confirm_private_target": req.ConfirmPrivateTarget,
			"error":                  errMsg,
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":   "重放请求失败: " + errMsg,
			"history": entry,
		})
		return
	}
	defer resp.Body.Close()

	limitedResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRepeaterResponseBytes+1))
	if readErr != nil {
		writeErr(w, http.StatusBadGateway, "读取目标响应失败: "+readErr.Error())
		return
	}
	respTruncated := false
	if int64(len(limitedResp)) > maxRepeaterResponseBytes {
		limitedResp = limitedResp[:maxRepeaterResponseBytes]
		respTruncated = true
	}

	rawResp, respHeadText := formatRawHTTPResponse(resp, limitedResp, respTruncated)

	// Optionally record the replayed exchange into the main Traffic history.
	var recordedTrafficID string
	if recordTraffic && tr != nil {
		if id, recErr := tr.RecordManualExchange(traffic.ManualExchangeInput{
			Method:     parsed.Method,
			URL:        targetURL.String(),
			Host:       host,
			Status:     resp.StatusCode,
			ReqCT:      parsed.Headers.Get("Content-Type"),
			RespCT:     resp.Header.Get("Content-Type"),
			ReqHead:    parsed.HeadText,
			ReqBody:    parsed.Body,
			RespHead:   respHeadText,
			RespBody:   limitedResp,
			RecordedAt: time.Now(),
		}); recErr == nil {
			recordedTrafficID = id
		} else {
			log.Printf("[repeater] record manual exchange failed: %v", recErr)
		}
	}

	entry, err := pg.AppendRepeaterHistory(r.Context(), db.RepeaterHistoryInput{
		TabID:             tabID,
		Owner:             owner,
		Scheme:            scheme,
		Host:              host,
		Port:              port,
		Method:            parsed.Method,
		URL:               targetURL.String(),
		RawRequest:        parsed.NormalizedRaw,
		RawResponse:       rawResp,
		Status:            resp.StatusCode,
		StatusText:        resp.Status,
		LatencyMs:         latencyMs,
		ReqBytes:          int64(len(parsed.NormalizedRaw)),
		RespBytes:         int64(len(rawResp)),
		RecordedTrafficID: recordedTrafficID,
	})
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}

	s.recordRepeaterAudit(r.Context(), r, tabID, "replay", req.Reason, map[string]any{
		"history_id":             entry.ID,
		"seq":                    entry.Seq,
		"method":                 parsed.Method,
		"scheme":                 scheme,
		"host":                   host,
		"port":                   port,
		"path":                   targetURL.Path,
		"status":                 resp.StatusCode,
		"latency_ms":             latencyMs,
		"resp_bytes":             len(rawResp),
		"record_traffic":         recordTraffic,
		"recorded_traffic_id":    recordedTrafficID,
		"confirm_private_target": req.ConfirmPrivateTarget,
	})

	updatedTab, _ := pg.GetRepeaterTab(tabID, owner)
	writeJSON(w, http.StatusOK, map[string]any{
		"entry":     entry,
		"tab":       updatedTab,
		"truncated": respTruncated,
	})
}

func (s *Server) bindRepeaterHistoryToFinding(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	historyID, ok := parseRepeaterIDParam(w, r)
	if !ok {
		return
	}
	entry, err := pg.GetRepeaterHistoryEntry(historyID, requestAuthSubject(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entry == nil {
		writeErr(w, http.StatusNotFound, "重放记录不存在")
		return
	}

	var req struct {
		FindingID int64  `json:"finding_id,string"`
		Role      string `json:"role"`
		Note      string `json:"note"`
	}
	if !decodeRepeaterJSON(w, r, &req) {
		return
	}
	if req.FindingID <= 0 {
		writeErr(w, http.StatusBadRequest, "请选择要绑定的漏洞")
		return
	}
	f, err := pg.GetFinding(req.FindingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "漏洞不存在")
		return
	}

	reqHead, reqBody, _ := splitRawHTTPPacket(entry.RawRequest)
	respHead, respBody, respCT := splitRawHTTPPacket(entry.RawResponse)
	sourceID := entry.RecordedTrafficID
	if sourceID == "" {
		sourceID = fmt.Sprintf("repeater-%d-%d", entry.TabID, entry.ID)
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "verification"
	}

	out, err := s.evidenceStore().BindRaw(r.Context(), req.FindingID, role, req.Note, evidence.RawEvidenceExchange{
		SourceTrafficID: sourceID,
		CapturedAt:      entry.CreatedAt.Unix(),
		URL:             entry.URL,
		Method:          entry.Method,
		Status:          entry.Status,
		ContentType:     respCT,
		ReqHead:         reqHead,
		ReqBody:         reqBody,
		RespHead:        respHead,
		RespBody:        respBody,
	})
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, trafficSummary(out))
}
