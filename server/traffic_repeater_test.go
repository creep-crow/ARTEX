package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestParseRawHTTPRequest(t *testing.T) {
	raw := "POST /api/v1/orders HTTP/1.1\nHost: shop.example.com\nContent-Type: application/json\nContent-Length: 999\n\n{\"item\":1}"
	parsed, err := parseRawHTTPRequest(raw, "shop.example.com", true)
	if err != nil {
		t.Fatalf("parseRawHTTPRequest: %v", err)
	}
	if parsed.Method != "POST" || parsed.Target != "/api/v1/orders" {
		t.Fatalf("unexpected method/target: %s %s", parsed.Method, parsed.Target)
	}
	if got := parsed.Headers.Get("Content-Length"); got != "10" {
		t.Fatalf("expected auto Content-Length=10, got %q", got)
	}
	if !strings.Contains(parsed.NormalizedRaw, "Content-Length: 10\r\n") {
		t.Fatalf("expected normalized raw to contain updated Content-Length: %q", parsed.NormalizedRaw)
	}

	// Invalid syntax returns clear error.
	if _, err := parseRawHTTPRequest("NOT_A_VALID_LINE", "shop.example.com", true); err == nil {
		t.Fatalf("expected error for malformed request line")
	}
	if _, err := parseRawHTTPRequest("GET / HTTP/1.1\nBadHeaderWithoutColon\n\n", "shop.example.com", true); err == nil {
		t.Fatalf("expected error for malformed header")
	}
}

func TestRepeaterEndToEndReplaySafetyAuditAndBindPG(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	tr, err := traffic.Open(dataDir+"/traffic", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	m.mu.Lock()
	m.traffic = tr
	m.mu.Unlock()

	srv := New(t.Context(), m, dataDir)
	h := srv.Handler()
	tok, _ := testAuthToken(t, srv, db.RoleOperator)
	reviewerTok, _ := testAuthToken(t, srv, db.RoleReviewer)

	reqJSON := func(token, method, path string, body any) (int, string) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}

	// Start a local target HTTP server to replay against.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Replay-Test", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"method":%q,"path":%q,"body":%q}`, r.Method, r.URL.RequestURI(), string(body))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	targetPort, _ := strconv.Atoi(targetURL.Port())

	// 1. Reviewer cannot create or send repeater tabs (403).
	code, _ := reqJSON(reviewerTok, "POST", "/api/traffic/repeater/tabs", map[string]any{
		"name": "forbidden",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for reviewer POST /api/traffic/repeater/tabs, got %d", code)
	}

	// 2. Operator creates a repeater tab.
	code, raw := reqJSON(tok, "POST", "/api/traffic/repeater/tabs", map[string]any{
		"name":        "Test Replay",
		"method":      "POST",
		"scheme":      "http",
		"host":        targetURL.Hostname(),
		"port":        targetPort,
		"raw_request": fmt.Sprintf("POST /echo?x=1 HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n\r\n{\"a\":1}", targetURL.Host),
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /api/traffic/repeater/tabs: %d %s", code, raw)
	}
	var tab db.RepeaterTab
	if err := json.Unmarshal([]byte(raw), &tab); err != nil {
		t.Fatalf("unmarshal tab: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, tab.ID)
	})

	// 3. Sending to loopback without confirm_private_target returns 409 requiring confirmation.
	sendPath := fmt.Sprintf("/api/traffic/repeater/tabs/%d/send", tab.ID)
	code, raw = reqJSON(tok, "POST", sendPath, map[string]any{
		"confirm_private_target": false,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for unconfirmed loopback target, got %d %s", code, raw)
	}
	var confirmResp struct {
		RequiresConfirmation bool `json:"requires_confirmation"`
	}
	if err := json.Unmarshal([]byte(raw), &confirmResp); err != nil || !confirmResp.RequiresConfirmation {
		t.Fatalf("expected requires_confirmation=true, got %s", raw)
	}

	// 4. Sending with confirm_private_target=true executes live request, records traffic, appends history, and writes audit log.
	code, raw = reqJSON(tok, "POST", sendPath, map[string]any{
		"confirm_private_target": true,
		"record_traffic":         true,
		"reason":                 "verify replay endpoint",
	})
	if code != http.StatusOK {
		t.Fatalf("POST send with confirm: %d %s", code, raw)
	}
	var sendResp struct {
		Entry db.RepeaterHistoryEntry `json:"entry"`
		Tab   db.RepeaterTab          `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &sendResp); err != nil {
		t.Fatalf("unmarshal sendResp: %v", err)
	}
	if sendResp.Entry.Status != 200 || sendResp.Entry.Seq != 1 || sendResp.Entry.RecordedTrafficID == "" {
		t.Fatalf("unexpected send entry: %+v", sendResp.Entry)
	}
	if !strings.Contains(sendResp.Entry.RawResponse, `"path":"/echo?x=1"`) {
		t.Fatalf("expected echoed body in raw_response, got: %s", sendResp.Entry.RawResponse)
	}

	// Verify audit event was written.
	var auditCount int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM governance_audit_events WHERE resource_type = 'traffic_repeater' AND resource_id = $1 AND action = 'replay'`, strconv.FormatInt(tab.ID, 10)).Scan(&auditCount); err != nil {
		t.Fatalf("query audit count: %v", err)
	}
	if auditCount < 1 {
		t.Fatalf("expected at least 1 governance_audit_events row for repeater replay, got %d", auditCount)
	}

	// 5. Create another tab from the recorded traffic exchange (from-traffic).
	code, raw = reqJSON(tok, "POST", "/api/traffic/repeater/from-traffic", map[string]any{
		"traffic_id": sendResp.Entry.RecordedTrafficID,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST from-traffic: %d %s", code, raw)
	}
	var fromTrafficResp struct {
		Tab db.RepeaterTab `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &fromTrafficResp); err != nil {
		t.Fatalf("unmarshal fromTrafficResp: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, fromTrafficResp.Tab.ID)
	})
	if !strings.Contains(fromTrafficResp.Tab.RawRequest, `{"a":1}`) {
		t.Fatalf("expected from-traffic tab to contain request body, got: %s", fromTrafficResp.Tab.RawRequest)
	}

	// 6. Bind replay history entry to a finding.
	task, err := m.CreateTask("repeater-bind-test", "test", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	taskNumID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, taskNumID)
	})
	dbTask, err := m.pg.GetTask(taskNumID)
	if err != nil || dbTask == nil {
		t.Fatalf("GetTask: %v", err)
	}
	recorded, err := srv.evidenceStore().Record(t.Context(), db.RecordFindingInput{
		TaskID:        dbTask.ID,
		ExplorationID: dbTask.ExplorationID,
		VulnClass:     "IDOR",
		Name:          "Repeater Test Finding",
		Severity:      "high",
		Summary:       "test summary",
	}, nil)
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	bindPath := fmt.Sprintf("/api/traffic/repeater/history/%d/bind-finding", sendResp.Entry.ID)
	code, raw = reqJSON(tok, "POST", bindPath, map[string]any{
		"finding_id": strconv.FormatInt(recorded.FindingID, 10),
		"role":       "verification",
		"note":       "replayed verification",
	})
	if code != http.StatusOK {
		t.Fatalf("POST bind-finding: %d %s", code, raw)
	}
	var ft db.FindingTraffic
	if err := json.Unmarshal([]byte(raw), &ft); err != nil {
		t.Fatalf("unmarshal FindingTraffic: %v", err)
	}
	if len(ft.Bindings) != 1 || ft.Bindings[0].Role != "verification" {
		t.Fatalf("expected 1 verification binding, got %+v", ft.Bindings)
	}

	// 7. Create a repeater tab back from the bound finding evidence (from-evidence).
	code, raw = reqJSON(tok, "POST", "/api/traffic/repeater/from-evidence", map[string]any{
		"finding_id": strconv.FormatInt(recorded.FindingID, 10),
		"binding_id": strconv.FormatInt(ft.Bindings[0].ID, 10),
	})
	if code != http.StatusCreated {
		t.Fatalf("POST from-evidence: %d %s", code, raw)
	}
	var fromEvResp struct {
		Tab db.RepeaterTab `json:"tab"`
	}
	if err := json.Unmarshal([]byte(raw), &fromEvResp); err != nil {
		t.Fatalf("unmarshal fromEvResp: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, fromEvResp.Tab.ID)
	})
	if !strings.Contains(fromEvResp.Tab.RawRequest, `{"a":1}`) {
		t.Fatalf("expected from-evidence tab to contain request body, got: %s", fromEvResp.Tab.RawRequest)
	}
}

func TestRepeaterDialControlPolicy(t *testing.T) {
	controlStrict := repeaterDialControl(false, nil)
	blockedAddrs := []string{
		"127.0.0.1:80",
		"127.0.0.2:8080",
		"[::1]:80",
		"[::ffff:127.0.0.1]:80",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fe80::1%eth0]:80",
		"10.0.0.1:80",
		"192.168.1.1:443",
		"[::ffff:10.0.0.1]:80",
		"100.64.0.1:80",
		"[::ffff:100.64.0.1]:80",
		"0.0.0.0:80",
		"[::]:80",
		"224.0.0.1:80",
		"[ff02::1]:80",
	}
	for _, addr := range blockedAddrs {
		err := controlStrict("tcp", addr, nil)
		if err == nil {
			t.Fatalf("repeaterDialControl(false) unexpectedly allowed %s", addr)
		}
		var safetyErr *repeaterDialSafetyError
		if !errors.As(err, &safetyErr) || !safetyErr.RequiresConfirmation {
			t.Fatalf("repeaterDialControl(false) for %s: want RequiresConfirmation error, got %v", addr, err)
		}
	}

	allowedAddrs := []string{
		"93.184.216.34:443",
		"[2606:2800:220:1:248:1893:25c8:1946]:443",
		"[::ffff:93.184.216.34]:443",
	}
	for _, addr := range allowedAddrs {
		if err := controlStrict("tcp", addr, nil); err != nil {
			t.Fatalf("repeaterDialControl(false) rejected public addr %s: %v", addr, err)
		}
	}

	// Explicit private/loopback opt-in allows loopback and private targets.
	controlOptIn := repeaterDialControl(true, nil)
	for _, addr := range []string{"127.0.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80", "10.0.0.1:80"} {
		if err := controlOptIn("tcp", addr, nil); err != nil {
			t.Fatalf("repeaterDialControl(true) rejected opted-in addr %s: %v", addr, err)
		}
	}

	// Global asset intercept IP rules remain hard-blocked even with opt-in, including IPv4-mapped IPv6.
	rules := []db.AssetInterceptRule{{ID: 7, Kind: "exact_ip", Pattern: "127.0.0.1", Enabled: true}}
	controlWithRule := repeaterDialControl(true, rules)
	for _, addr := range []string{"127.0.0.1:80", "[::ffff:127.0.0.1]:80"} {
		err := controlWithRule("tcp", addr, nil)
		if err == nil {
			t.Fatalf("repeaterDialControl with IP rule unexpectedly allowed %s", addr)
		}
		var safetyErr *repeaterDialSafetyError
		if !errors.As(err, &safetyErr) || !safetyErr.HardBlocked {
			t.Fatalf("repeaterDialControl with IP rule for %s: want HardBlocked, got %v", addr, err)
		}
	}
}

func TestRepeaterDialContextDNSRebindingInitialAndRedirect(t *testing.T) {
	var secretHits atomic.Int32
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("internal-secret"))
	}))
	defer secretSrv.Close()
	secretURL, _ := url.Parse(secretSrv.URL)

	var redirectorHits atomic.Int32
	redirectorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectorHits.Add(1)
		http.Redirect(w, r, fmt.Sprintf("http://rebind-redirect.example:%s/secret", secretURL.Port()), http.StatusFound)
	}))
	defer redirectorSrv.Close()
	redirectorURL, _ := url.Parse(redirectorSrv.URL)

	const syntheticPublicIP = "93.184.216.34"

	cases := []struct {
		name       string
		reboundIP  net.IP
		wantSubstr string
	}{
		{name: "loopback IPv4", reboundIP: net.ParseIP("127.0.0.1"), wantSubstr: "127.0.0.1"},
		{name: "IPv4-mapped IPv6 loopback", reboundIP: net.ParseIP("::ffff:127.0.0.1"), wantSubstr: "127.0.0.1"},
		{name: "cloud metadata link-local", reboundIP: net.ParseIP("169.254.169.254"), wantSubstr: "169.254.169.254"},
		{name: "IPv4-mapped IPv6 cloud metadata", reboundIP: net.ParseIP("::ffff:169.254.169.254"), wantSubstr: "169.254.169.254"},
	}

	for _, tc := range cases {
		t.Run("initial/"+tc.name, func(t *testing.T) {
			secretHits.Store(0)
			var lookups atomic.Int32
			srv := &Server{
				repeaterLookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
					if host == "rebind-init.example" {
						// Lookup #1 (checkRepeaterTargetSafety) returns public IP;
						// Lookup #2 (DialContext) rebinds to internal/metadata IP.
						if lookups.Add(1) == 1 {
							return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
						}
						return []net.IPAddr{{IP: tc.reboundIP}}, nil
					}
					return nil, fmt.Errorf("unexpected host %s", host)
				},
			}

			targetURL, _ := url.Parse(fmt.Sprintf("http://rebind-init.example:%s/secret", secretURL.Port()))
			safety := srv.checkRepeaterTargetSafety(t.Context(), targetURL, false)
			if safety.HardBlocked || safety.RequiresConfirmation {
				t.Fatalf("expected pre-check to pass on first public resolution, got %+v", safety)
			}

			transport := &http.Transport{
				DialContext: srv.newRepeaterDialContext(false, nil),
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}

			resp, err := client.Get(targetURL.String())
			if err == nil {
				_ = resp.Body.Close()
				t.Fatalf("expected dial-time SSRF error on initial DNS rebinding, got HTTP %d", resp.StatusCode)
			}
			var safetyErr *repeaterDialSafetyError
			if !errors.As(err, &safetyErr) || !safetyErr.RequiresConfirmation {
				t.Fatalf("expected repeaterDialSafetyError(RequiresConfirmation), got %v", err)
			}
			if !strings.Contains(safetyErr.Reason, tc.wantSubstr) {
				t.Fatalf("expected reason to mention %q, got %q", tc.wantSubstr, safetyErr.Reason)
			}
			if secretHits.Load() != 0 {
				t.Fatalf("internal secret server was hit %d times, want 0", secretHits.Load())
			}
		})

		t.Run("redirect/"+tc.name, func(t *testing.T) {
			secretHits.Store(0)
			redirectorHits.Store(0)
			var redirectLookups atomic.Int32
			srv := &Server{
				repeaterLookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
					switch host {
					case "public.example":
						return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
					case "rebind-redirect.example":
						// Lookup #1 (CheckRedirect) returns public IP;
						// Lookup #2 (DialContext) rebinds to internal/metadata IP.
						if redirectLookups.Add(1) == 1 {
							return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
						}
						return []net.IPAddr{{IP: tc.reboundIP}}, nil
					default:
						return nil, fmt.Errorf("unexpected host %s", host)
					}
				},
				repeaterDialAddressHook: func(ctx context.Context, network, pinnedAddr string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
					if pinnedAddr == net.JoinHostPort(syntheticPublicIP, redirectorURL.Port()) {
						return (&net.Dialer{}).DialContext(ctx, network, redirectorSrv.Listener.Addr().String())
					}
					return dial(ctx, network, pinnedAddr)
				},
			}

			transport := &http.Transport{
				DialContext: srv.newRepeaterDialContext(false, nil),
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{
				Transport: transport,
				CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
					s := srv.checkRepeaterTargetSafety(nextReq.Context(), nextReq.URL, false)
					if s.HardBlocked {
						return &repeaterDialSafetyError{HardBlocked: true, Reason: s.Reason}
					}
					if s.RequiresConfirmation {
						return &repeaterDialSafetyError{RequiresConfirmation: true, Reason: s.Reason}
					}
					return nil
				},
			}

			startURL := fmt.Sprintf("http://public.example:%s/start", redirectorURL.Port())
			resp, err := client.Get(startURL)
			if err == nil {
				_ = resp.Body.Close()
				t.Fatalf("expected dial-time SSRF error on redirect DNS rebinding, got HTTP %d", resp.StatusCode)
			}
			var safetyErr *repeaterDialSafetyError
			if !errors.As(err, &safetyErr) || !safetyErr.RequiresConfirmation {
				t.Fatalf("expected repeaterDialSafetyError(RequiresConfirmation) on redirect, got %v", err)
			}
			if redirectorHits.Load() != 1 {
				t.Fatalf("expected redirector to be hit once, got %d", redirectorHits.Load())
			}
			if secretHits.Load() != 0 {
				t.Fatalf("internal secret server was hit %d times on redirect rebinding, want 0", secretHits.Load())
			}
		})
	}
}

func TestRepeaterSendEndpointDNSRebindingInitialAndRedirectPG(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	srv := New(t.Context(), m, dataDir)
	h := srv.Handler()
	tok, _ := testAuthToken(t, srv, db.RoleOperator)

	reqJSON := func(method, path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}

	var secretHits atomic.Int32
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("secret-ok"))
	}))
	defer secretSrv.Close()
	secretURL, _ := url.Parse(secretSrv.URL)
	secretPort, _ := strconv.Atoi(secretURL.Port())

	var redirectorHits atomic.Int32
	redirectorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectorHits.Add(1)
		http.Redirect(w, r, fmt.Sprintf("http://rebind-redirect.example:%d/secret", secretPort), http.StatusFound)
	}))
	defer redirectorSrv.Close()
	redirectorURL, _ := url.Parse(redirectorSrv.URL)
	redirectorPort, _ := strconv.Atoi(redirectorURL.Port())

	const syntheticPublicIP = "93.184.216.34"
	var initLookups atomic.Int32
	var redirectLookups atomic.Int32

	srv.repeaterLookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind-init.example":
			if initLookups.Add(1) == 1 {
				return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "public.example":
			return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
		case "rebind-redirect.example":
			if redirectLookups.Add(1) == 1 {
				return []net.IPAddr{{IP: net.ParseIP(syntheticPublicIP)}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("::ffff:127.0.0.1")}}, nil
		default:
			return nil, fmt.Errorf("unexpected host %s", host)
		}
	}
	srv.repeaterDialAddressHook = func(ctx context.Context, network, pinnedAddr string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
		if pinnedAddr == net.JoinHostPort(syntheticPublicIP, redirectorURL.Port()) {
			return (&net.Dialer{}).DialContext(ctx, network, redirectorSrv.Listener.Addr().String())
		}
		return dial(ctx, network, pinnedAddr)
	}

	// 1. Initial request DNS rebinding must return 409 requires_confirmation and never hit secretSrv.
	code, raw := reqJSON("POST", "/api/traffic/repeater/tabs", map[string]any{
		"name":        "Rebind Initial",
		"method":      "GET",
		"scheme":      "http",
		"host":        "rebind-init.example",
		"port":        secretPort,
		"raw_request": fmt.Sprintf("GET /secret HTTP/1.1\r\nHost: rebind-init.example:%d\r\n\r\n", secretPort),
	})
	if code != http.StatusCreated {
		t.Fatalf("create initial rebind tab: %d %s", code, raw)
	}
	var initTab db.RepeaterTab
	_ = json.Unmarshal([]byte(raw), &initTab)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, initTab.ID) })

	code, raw = reqJSON("POST", fmt.Sprintf("/api/traffic/repeater/tabs/%d/send", initTab.ID), map[string]any{
		"confirm_private_target": false,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 on initial DNS rebinding, got %d %s", code, raw)
	}
	var confirmResp struct {
		RequiresConfirmation bool `json:"requires_confirmation"`
	}
	if err := json.Unmarshal([]byte(raw), &confirmResp); err != nil || !confirmResp.RequiresConfirmation {
		t.Fatalf("expected requires_confirmation=true on initial DNS rebinding, got %s", raw)
	}
	if secretHits.Load() != 0 {
		t.Fatalf("secretSrv hit %d times on initial DNS rebinding, want 0", secretHits.Load())
	}

	// 2. Redirect DNS rebinding (to ::ffff:127.0.0.1) must return 409 requires_confirmation and never hit secretSrv.
	follow := true
	code, raw = reqJSON("POST", "/api/traffic/repeater/tabs", map[string]any{
		"name":             "Rebind Redirect",
		"method":           "GET",
		"scheme":           "http",
		"host":             "public.example",
		"port":             redirectorPort,
		"follow_redirects": follow,
		"raw_request":      fmt.Sprintf("GET /start HTTP/1.1\r\nHost: public.example:%d\r\n\r\n", redirectorPort),
	})
	if code != http.StatusCreated {
		t.Fatalf("create redirect rebind tab: %d %s", code, raw)
	}
	var redirTab db.RepeaterTab
	_ = json.Unmarshal([]byte(raw), &redirTab)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE id = $1`, redirTab.ID) })

	code, raw = reqJSON("POST", fmt.Sprintf("/api/traffic/repeater/tabs/%d/send", redirTab.ID), map[string]any{
		"follow_redirects":       true,
		"confirm_private_target": false,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 on redirect DNS rebinding, got %d %s", code, raw)
	}
	confirmResp.RequiresConfirmation = false
	if err := json.Unmarshal([]byte(raw), &confirmResp); err != nil || !confirmResp.RequiresConfirmation {
		t.Fatalf("expected requires_confirmation=true on redirect DNS rebinding, got %s", raw)
	}
	if redirectorHits.Load() != 1 {
		t.Fatalf("expected redirectorSrv hit once, got %d", redirectorHits.Load())
	}
	if secretHits.Load() != 0 {
		t.Fatalf("secretSrv hit %d times on redirect DNS rebinding, want 0", secretHits.Load())
	}

	// 3. Explicit operator opt-in (confirm_private_target=true) allows the redirect to complete.
	redirectLookups.Store(0)
	code, raw = reqJSON("POST", fmt.Sprintf("/api/traffic/repeater/tabs/%d/send", redirTab.ID), map[string]any{
		"follow_redirects":       true,
		"confirm_private_target": true,
	})
	if code != http.StatusOK {
		t.Fatalf("expected 200 when confirm_private_target=true, got %d %s", code, raw)
	}
	if secretHits.Load() != 1 {
		t.Fatalf("expected secretSrv hit once with confirm_private_target=true, got %d", secretHits.Load())
	}
}
