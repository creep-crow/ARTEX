package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// AllowLocalTargetsEnv opts in to allowing loopback (127.0.0.0/8, ::1) targets
// and proxies for outbound LLM and web-search HTTP clients (e.g. local Ollama
// or vLLM gateways). Link-local (including cloud metadata 169.254.169.254 and
// fe80::/10), unspecified, and multicast addresses remain unconditionally
// blocked even when this variable is set.
const AllowLocalTargetsEnv = "ARTEX_LLM_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether ip is blocked for outbound LLM/web-search
// connections. Link-local (169.254.0.0/16, fe80::/10, including IPv4-mapped
// IPv6), unspecified, and multicast addresses are always blocked. Loopback is
// blocked unless allowLoopback is true. RFC 1918 private networks remain
// allowed for self-hosted internal gateways.
func isBlockedDialIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	return false
}

func checkDialIP(ip net.IP) error {
	if isBlockedDialIP(ip, allowLocalTargets()) {
		if ip != nil && ip.IsLoopback() {
			return fmt.Errorf("outbound: blocked loopback target %s (set %s=1 to allow local targets)", ip, AllowLocalTargetsEnv)
		}
		return fmt.Errorf("outbound: blocked dial target IP %s", ip)
	}
	return nil
}

// outboundDialControl is a net.Dialer.Control hook that validates the resolved
// destination IP right before the socket connects. This enforces the IP policy
// on direct targets, HTTP(S) proxies, and SOCKS5 proxies alike, and defends
// against DNS rebinding.
func outboundDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("outbound: invalid dial target address %q", host)
	}
	return checkDialIP(ip)
}

// ParseProxyURL parses and validates an outbound proxy URL, restricting the
// scheme to http, https, or socks5 and requiring a non-empty hostname.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("llm: invalid proxy %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", raw)
	default:
		return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("llm: proxy %q missing host", raw)
	}
	return u, nil
}

// normalizedURLOrigin returns a canonical "scheme://host:port" origin for u
// using effective default ports (80 for http, 443 for https).
func normalizedURLOrigin(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if scheme == "" || host == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", false
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// OutboundCheckRedirect rejects redirect loops (>5 hops) and any cross-origin
// redirect (different scheme, host, or effective port) so credentials such as
// Authorization or x-api-key headers are never forwarded to another origin.
func OutboundCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("outbound: too many redirects")
	}
	if len(via) > 0 {
		origOrigin, origOK := normalizedURLOrigin(via[0].URL)
		nextOrigin, nextOK := normalizedURLOrigin(req.URL)
		if !origOK || !nextOK || origOrigin != nextOrigin {
			return fmt.Errorf("outbound: blocked cross-origin redirect (%s -> %s)", via[0].URL.Host, req.URL.Host)
		}
	}
	return nil
}

// NewOutboundTransport builds a cloned http.Transport with dial-time SSRF IP
// filtering and optional validated proxy routing (http/https/socks5). Empty
// proxy connects directly without falling back to *_PROXY env vars.
func NewOutboundTransport(proxy string) (*http.Transport, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   outboundDialControl,
	}
	transport.DialContext = dialer.DialContext

	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // 留空=直连,不回退 HTTP_PROXY/HTTPS_PROXY 环境变量
	} else {
		proxyURL, err := ParseProxyURL(proxy)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return transport, nil
}

// NewOutboundHTTPClient builds an http.Client with dial-time SSRF IP filtering,
// optional validated proxy routing, and cross-origin redirect rejection.
func NewOutboundHTTPClient(proxy string, timeout time.Duration) (*http.Client, error) {
	transport, err := NewOutboundTransport(proxy)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: OutboundCheckRedirect,
	}, nil
}

// ValidateOutboundTarget parses rawURL, validates its scheme against
// allowedSchemes (defaulting to http/https if none are provided), and checks
// that its literal or DNS-resolved IP(s) are permitted by the outbound IP
// policy. This is used before handing a URL or proxy to third-party clients
// (such as norma/tool.WebSearchProbe) that construct their own http.Transport.
func ValidateOutboundTarget(ctx context.Context, rawURL string, allowedSchemes ...string) error {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("outbound: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if len(allowedSchemes) == 0 {
		allowedSchemes = []string{"http", "https"}
	}
	schemeOK := false
	for _, s := range allowedSchemes {
		if scheme == strings.ToLower(s) {
			schemeOK = true
			break
		}
	}
	if !schemeOK {
		return fmt.Errorf("outbound: unsupported URL scheme %q", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("outbound: URL %q missing host", rawURL)
	}
	cleanHost := host
	if idx := strings.IndexByte(cleanHost, '%'); idx >= 0 {
		cleanHost = cleanHost[:idx]
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		return checkDialIP(ip)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil {
		return fmt.Errorf("outbound: resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("outbound: no IP addresses resolved for %q", host)
	}
	for _, addr := range addrs {
		if err := checkDialIP(addr.IP); err != nil {
			return err
		}
	}
	return nil
}
