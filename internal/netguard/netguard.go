// Package netguard provides the shared outbound SSRF dial and same-origin
// redirect guard used by ARTEX's LLM, MCP, and notification clients.
package netguard

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
)

// DefaultMaxRedirects is the default maximum number of HTTP redirect hops
// allowed before failing closed.
const DefaultMaxRedirects = 5

// AllowLocalTargets reports whether envVar is explicitly enabled ("1" or
// case-insensitive "true") to opt in to dialing loopback targets.
func AllowLocalTargets(envVar string) bool {
	v := strings.TrimSpace(os.Getenv(envVar))
	return v == "1" || strings.EqualFold(v, "true")
}

// StripIPZone removes an IPv6 zone identifier suffix (e.g. "%eth0") from host.
func StripIPZone(host string) string {
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		return host[:idx]
	}
	return host
}

// ParseIP trims whitespace, strips any IPv6 "%zone" suffix, and parses host as
// a literal IP address. Returns nil if host is not a valid IP literal.
func ParseIP(host string) net.IP {
	return net.ParseIP(StripIPZone(strings.TrimSpace(host)))
}

// IsBlockedDialIP reports whether ip is blocked under ARTEX's unified outbound
// SSRF policy.
//
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
// are normalized via ip.To4() before evaluation. Nil, link-local unicast and
// multicast (169.254.0.0/16, fe80::/10), interface-local multicast, unspecified
// (0.0.0.0, ::), and multicast addresses are unconditionally blocked. Loopback
// addresses (127.0.0.0/8, ::1) are blocked unless allowLoopback is true.
// RFC1918 private networks remain allowed for self-hosted internal services.
func IsBlockedDialIP(ip net.IP, allowLoopback bool) bool {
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

// DialControlOptions configures the net.Dialer.Control hook returned by
// DialControl.
type DialControlOptions struct {
	// AllowLoopback is evaluated on each dial attempt to decide whether
	// loopback targets are allowed. If nil, loopback targets are blocked.
	AllowLoopback func() bool

	// FormatInvalidAddress formats the error returned when the dial address
	// host cannot be parsed as an IP literal. If nil, a default error is used.
	FormatInvalidAddress func(host string) error

	// FormatBlockedIP formats the error returned when the resolved IP is
	// rejected by IsBlockedDialIP. If nil, a default error is used.
	FormatBlockedIP func(ip net.IP) error
}

// DialControl builds a net.Dialer.Control hook that validates the resolved
// destination IP right before the socket connects, stripping IPv6 "%zone"
// suffixes before parsing.
func DialControl(opts DialControlOptions) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		cleanHost := StripIPZone(strings.TrimSpace(host))
		ip := net.ParseIP(cleanHost)
		if ip == nil {
			if opts.FormatInvalidAddress != nil {
				return opts.FormatInvalidAddress(cleanHost)
			}
			return fmt.Errorf("netguard: invalid dial target address %q", cleanHost)
		}
		allowLoopback := opts.AllowLoopback != nil && opts.AllowLoopback()
		if IsBlockedDialIP(ip, allowLoopback) {
			if opts.FormatBlockedIP != nil {
				return opts.FormatBlockedIP(ip)
			}
			return fmt.Errorf("netguard: blocked dial target IP %s", ip)
		}
		return nil
	}
}

// EffectivePort returns u's explicit port, or the canonical default port ("80"
// for http, "443" for https). Returns "" for nil URLs or non-HTTP(S) schemes
// without an explicit port.
func EffectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

// SameOrigin reports whether a and b are valid http/https URLs sharing the same
// canonical scheme, host (case-folded hostname or equal IP via net.IP.Equal),
// and effective port (80 for http, 443 for https).
func SameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	schemeA := strings.ToLower(strings.TrimSpace(a.Scheme))
	schemeB := strings.ToLower(strings.TrimSpace(b.Scheme))
	if (schemeA != "http" && schemeA != "https") || schemeA != schemeB {
		return false
	}
	hostA := strings.TrimSpace(a.Hostname())
	hostB := strings.TrimSpace(b.Hostname())
	if hostA == "" || hostB == "" {
		return false
	}
	portA := EffectivePort(a)
	portB := EffectivePort(b)
	if portA == "" || portA != portB {
		return false
	}
	if ipA, ipB := net.ParseIP(hostA), net.ParseIP(hostB); ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}
	return strings.EqualFold(hostA, hostB)
}

// RedirectOptions configures the http.Client.CheckRedirect callback returned by
// CheckSameOriginRedirect.
type RedirectOptions struct {
	// MaxRedirects caps the number of redirect hops. Defaults to
	// DefaultMaxRedirects (5) when <= 0.
	MaxRedirects int

	// FormatTooManyRedirects formats the error returned when len(via) reaches
	// MaxRedirects. If nil, a default error is used.
	FormatTooManyRedirects func(maxRedirects int) error

	// FormatCrossOrigin formats the error returned when req.URL does not share
	// canonical origin with via[0].URL. If nil, a default error is used.
	FormatCrossOrigin func(origURL, nextURL *url.URL) error
}

// CheckSameOriginRedirect builds an http.Client.CheckRedirect function that
// enforces a redirect hop limit (default 5) and rejects cross-origin redirects
// using canonical scheme, host/IP, and effective default port comparison.
func CheckSameOriginRedirect(opts RedirectOptions) func(req *http.Request, via []*http.Request) error {
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			if opts.FormatTooManyRedirects != nil {
				return opts.FormatTooManyRedirects(maxRedirects)
			}
			return fmt.Errorf("netguard: stopped after %d redirects", maxRedirects)
		}
		if len(via) > 0 {
			var origURL, nextURL *url.URL
			if via[0] != nil {
				origURL = via[0].URL
			}
			if req != nil {
				nextURL = req.URL
			}
			if !SameOrigin(origURL, nextURL) {
				if opts.FormatCrossOrigin != nil {
					return opts.FormatCrossOrigin(origURL, nextURL)
				}
				origHost, nextHost := "", ""
				if origURL != nil {
					origHost = origURL.Host
				}
				if nextURL != nil {
					nextHost = nextURL.Host
				}
				return fmt.Errorf("netguard: blocked cross-origin redirect (%s -> %s)", origHost, nextHost)
			}
		}
		return nil
	}
}
