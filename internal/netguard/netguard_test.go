package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAllowLocalTargets(t *testing.T) {
	const envVar = "ARTEX_NETGUARD_TEST_ALLOW_LOCAL"
	cases := []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"yes", false},
		{"1", true},
		{" 1 ", true},
		{"true", true},
		{"TRUE", true},
		{" True ", true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("val=%q", tc.val), func(t *testing.T) {
			t.Setenv(envVar, tc.val)
			if got := AllowLocalTargets(envVar); got != tc.want {
				t.Fatalf("AllowLocalTargets(%q) with %q = %v, want %v", envVar, tc.val, got, tc.want)
			}
		})
	}
}

func TestParseIPStripsZone(t *testing.T) {
	if ip := ParseIP("fe80::1%eth0"); ip == nil || !ip.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("ParseIP(fe80::1%%eth0) = %v, want fe80::1", ip)
	}
	if ip := ParseIP(" 127.0.0.1 "); ip == nil || !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("ParseIP(127.0.0.1) = %v, want 127.0.0.1", ip)
	}
	if ip := ParseIP("example.com"); ip != nil {
		t.Fatalf("ParseIP(example.com) = %v, want nil", ip)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	cases := []struct {
		name          string
		ip            string
		allowLoopback bool
		wantBlocked   bool
	}{
		{"nil ip blocked", "", false, true},
		{"nil ip blocked with opt-in", "", true, true},
		{"loopback v4 default blocked", "127.0.0.1", false, true},
		{"loopback v4 alt default blocked", "127.0.0.2", false, true},
		{"loopback v6 default blocked", "::1", false, true},
		{"loopback v4-mapped v6 default blocked", "::ffff:127.0.0.1", false, true},
		{"loopback v4 allowed with opt-in", "127.0.0.1", true, false},
		{"loopback v6 allowed with opt-in", "::1", true, false},
		{"loopback v4-mapped v6 allowed with opt-in", "::ffff:127.0.0.1", true, false},
		{"metadata 169.254.169.254 blocked", "169.254.169.254", false, true},
		{"metadata 169.254.169.254 blocked with opt-in", "169.254.169.254", true, true},
		{"metadata v4-mapped v6 blocked with opt-in", "::ffff:169.254.169.254", true, true},
		{"link-local v6 fe80::1 blocked with opt-in", "fe80::1", true, true},
		{"unspecified v4 blocked with opt-in", "0.0.0.0", true, true},
		{"unspecified v6 blocked with opt-in", "::", true, true},
		{"multicast v4 blocked with opt-in", "224.0.0.1", true, true},
		{"multicast v6 blocked with opt-in", "ff02::1", true, true},
		{"interface-local multicast v6 blocked with opt-in", "ff01::1", true, true},
		{"rfc1918 10.x allowed", "10.0.0.5", false, false},
		{"rfc1918 172.16.x allowed", "172.16.1.2", false, false},
		{"rfc1918 192.168.x allowed", "192.168.1.10", false, false},
		{"public v4 allowed", "93.184.216.34", false, false},
		{"public v6 allowed", "2606:4700::1111", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ip net.IP
			if tc.ip != "" {
				ip = net.ParseIP(tc.ip)
				if ip == nil {
					t.Fatalf("failed to parse IP %q", tc.ip)
				}
			}
			if got := IsBlockedDialIP(ip, tc.allowLoopback); got != tc.wantBlocked {
				t.Fatalf("IsBlockedDialIP(%s, %v) = %v, want %v", tc.ip, tc.allowLoopback, got, tc.wantBlocked)
			}
		})
	}
}

func TestDialControl(t *testing.T) {
	const envVar = "ARTEX_NETGUARD_DIAL_TEST"
	ctrl := DialControl(DialControlOptions{
		AllowLoopback: func() bool { return AllowLocalTargets(envVar) },
		FormatInvalidAddress: func(host string) error {
			return fmt.Errorf("custom-invalid:%s", host)
		},
		FormatBlockedIP: func(ip net.IP) error {
			return fmt.Errorf("custom-blocked:%s", ip)
		},
	})

	t.Setenv(envVar, "")
	if err := ctrl("tcp4", "127.0.0.1:8080", nil); err == nil || !strings.Contains(err.Error(), "custom-blocked:127.0.0.1") {
		t.Fatalf("expected custom blocked error for 127.0.0.1, got %v", err)
	}
	if err := ctrl("tcp4", "not-an-ip:80", nil); err == nil || !strings.Contains(err.Error(), "custom-invalid:not-an-ip") {
		t.Fatalf("expected custom invalid error for not-an-ip, got %v", err)
	}

	t.Setenv(envVar, "1")
	if err := ctrl("tcp4", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("expected 127.0.0.1 allowed when %s=1, got %v", envVar, err)
	}
	if err := ctrl("tcp6", "[::1]:8080", nil); err != nil {
		t.Fatalf("expected ::1 allowed when %s=1, got %v", envVar, err)
	}
	for _, addr := range []string{
		"169.254.169.254:80",
		"[fe80::1]:80",
		"[fe80::1%eth0]:80",
		"0.0.0.0:80",
		"[::]:80",
		"224.0.0.1:80",
		"[ff02::1]:80",
	} {
		if err := ctrl("tcp", addr, nil); err == nil {
			t.Fatalf("expected %s to remain blocked even when %s=1", addr, envVar)
		}
	}
	if err := ctrl("tcp4", "10.0.0.5:443", nil); err != nil {
		t.Fatalf("expected RFC1918 10.0.0.5 allowed, got %v", err)
	}
}

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{"identical https", "https://example.com/a", "https://example.com/b", true},
		{"https implicit vs explicit 443", "https://example.com/a", "https://example.com:443/b", true},
		{"http implicit vs explicit 80", "http://example.com/a", "http://example.com:80/b", true},
		{"case-insensitive scheme and host", "HTTPS://Example.COM/a", "https://example.com:443/b", true},
		{"ipv6 default port and hex case", "https://[2001:db8::1]:443/a", "https://[2001:DB8::1]/b", true},
		{"ipv6 expanded vs compressed", "http://[0:0:0:0:0:0:0:1]:80/a", "http://[::1]/b", true},
		{"scheme downgrade rejected", "https://example.com/a", "http://example.com/a", false},
		{"different port rejected", "https://example.com/a", "https://example.com:8443/a", false},
		{"http port 443 vs https port 443 rejected", "http://example.com:443/a", "https://example.com/a", false},
		{"different host rejected", "https://a.example.com/a", "https://b.example.com/a", false},
		{"non-http scheme rejected", "ftp://example.com/a", "ftp://example.com/b", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ua, err := url.Parse(tc.a)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.a, err)
			}
			ub, err := url.Parse(tc.b)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.b, err)
			}
			if got := SameOrigin(ua, ub); got != tc.want {
				t.Fatalf("SameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
	if SameOrigin(nil, &url.URL{Scheme: "https", Host: "example.com"}) {
		t.Fatal("expected nil URL to fail SameOrigin")
	}
}

func TestCheckSameOriginRedirect(t *testing.T) {
	tooManyErr := errors.New("too-many")
	check := CheckSameOriginRedirect(RedirectOptions{
		FormatTooManyRedirects: func(int) error { return tooManyErr },
		FormatCrossOrigin: func(origURL, nextURL *url.URL) error {
			return fmt.Errorf("cross:%s->%s", origURL.Host, nextURL.Host)
		},
	})

	req := func(raw string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", raw, err)
		}
		return r
	}

	orig := req("https://example.com/start")
	// Equivalent default-port origin allowed.
	if err := check(req("https://example.com:443/next"), []*http.Request{orig}); err != nil {
		t.Fatalf("expected equivalent default-port redirect allowed, got %v", err)
	}
	// Cross-scheme rejected.
	if err := check(req("http://example.com/next"), []*http.Request{orig}); err == nil {
		t.Fatal("expected cross-scheme redirect to be rejected")
	}
	// Cross-port rejected.
	if err := check(req("https://example.com:8443/next"), []*http.Request{orig}); err == nil {
		t.Fatal("expected cross-port redirect to be rejected")
	}
	// 4 prior hops allowed (5th request).
	if err := check(req("https://example.com/hop4"), []*http.Request{orig, orig, orig, orig}); err != nil {
		t.Fatalf("expected 4 hops allowed, got %v", err)
	}
	// 5 prior hops rejected.
	if err := check(req("https://example.com/hop5"), []*http.Request{orig, orig, orig, orig, orig}); !errors.Is(err, tooManyErr) {
		t.Fatalf("expected tooManyErr on 5th hop, got %v", err)
	}
}
