package traffic

import (
	"fmt"
	"testing"
)

func seedFilterExchanges(t *testing.T, tr *Traffic) {
	t.Helper()
	rows := []struct {
		id          string
		ts          int64
		host        string
		method      string
		urlTemplate string
		url         string
		status      int
		contentType string
		respLen     int
	}{
		{"1-0001", 10, "api.acme.com", "GET", "/v1/users", "https://api.acme.com/v1/users", 200, "application/json; charset=utf-8", 512},
		{"1-0002", 20, "api.acme.com:8443", "POST", "/v1/orders", "https://api.acme.com:8443/v1/orders", 201, "application/json", 640},
		{"1-0003", 30, "www.acme.com", "GET", "/index.html", "https://www.acme.com/index.html", 200, "text/html; charset=utf-8", 4096},
		{"1-0004", 40, "www.acme.com", "GET", "/assets/logo.png", "https://www.acme.com/assets/logo.png", 200, "image/png", 12000},
		{"1-0005", 50, "www.acme.com", "GET", "/assets/app.css", "https://www.acme.com/assets/app.css", 304, "text/css", 0},
		{"1-0006", 60, "www.acme.com", "GET", "/fonts/inter.woff2", "https://www.acme.com/fonts/inter.woff2", 200, "font/woff2", 24000},
		{"1-0007", 70, "www.acme.com", "GET", "/media/intro.mp4", "https://www.acme.com/media/intro.mp4", 206, "video/mp4", 98000},
		{"1-0008", 80, "cdn.acme.com", "GET", "/bundle.js", "https://cdn.acme.com/bundle.js", 200, "application/javascript", 15000},
		{"1-0009", 90, "10.20.30.40:8080", "GET", "/healthz", "http://10.20.30.40:8080/healthz", 200, "text/plain", 2},
		{"1-0010", 100, "thirdparty.example.org", "GET", "/telemetry", "https://thirdparty.example.org/telemetry", 404, "application/json", 64},
	}
	for _, r := range rows {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			r.id, r.ts, r.host, r.method, r.urlTemplate, r.url, r.status, r.contentType, 0, r.respLen, ""); err != nil {
			t.Fatalf("seed %s: %v", r.id, err)
		}
	}
}

func TestContentTypeIndexCreatedIdempotently(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var name string
	if err := tr.DB().QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_ex_content_type'`).Scan(&name); err != nil {
		t.Fatalf("expected idx_ex_content_type index: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	// Re-opening the same SQLite capture file must succeed idempotently.
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer tr2.Close()
}

func TestPageHideStaticAndExclusions(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seedFilterExchanges(t, tr)

	// HideStatic removes image/png, text/css, font/woff2, video/mp4 (4 rows), leaving 6.
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, HideStatic: true}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 6 || len(rows) != 6 {
		t.Fatalf("HideStatic got total=%d len=%d, want 6", total, len(rows))
	}
	for _, r := range rows {
		switch r.ID {
		case "1-0004", "1-0005", "1-0006", "1-0007":
			t.Fatalf("HideStatic leaked static exchange %s (%s)", r.ID, r.ContentType)
		}
	}

	// Positive MimeTypes: json matches 1-0001, 1-0002, 1-0010.
	rows, total, err = tr.Page(PageQuery{RespMin: -1, RespMax: -1, MimeTypes: []string{"json"}}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(rows) != 3 {
		t.Fatalf("MimeTypes=[json] got total=%d len=%d, want 3", total, len(rows))
	}

	// Combine HideStatic + ExcludeHosts + ExcludePaths + ExcludeStatus + ExcludeMimes.
	rows, total, err = tr.Page(PageQuery{
		RespMin:       -1,
		RespMax:       -1,
		HideStatic:    true,
		ExcludeHosts:  []string{"cdn.acme.com", "thirdparty.example.org"},
		ExcludePaths:  []string{"/healthz"},
		ExcludeStatus: []string{"201"},
		ExcludeMimes:  []string{"html"},
	}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != "1-0001" {
		t.Fatalf("combined exclusions got total=%d rows=%+v, want only 1-0001", total, rows)
	}

	// Status class exclusion (4xx excludes 1-0010).
	rows, total, err = tr.Page(PageQuery{
		RespMin:       -1,
		RespMax:       -1,
		MimeTypes:     []string{"json"},
		ExcludeStatus: []string{"4xx"},
	}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("ExcludeStatus=[4xx] got total=%d len=%d, want 2", total, len(rows))
	}
}

func TestPageInScopeFiltering(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seedFilterExchanges(t, tr)

	// Empty scope with InScope=true must fail closed (0 rows).
	rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, InScope: true}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(rows) != 0 {
		t.Fatalf("empty scope got total=%d len=%d, want 0", total, len(rows))
	}

	// Exact host matches both api.acme.com and api.acme.com:8443.
	rows, total, err = tr.Page(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"api.acme.com"},
	}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("ScopeHosts=[api.acme.com] got total=%d len=%d, want 2", total, len(rows))
	}

	// Root domain + CIDR matches all *.acme.com (8 rows) + 10.20.30.40:8080 (1 row) = 9 rows, excluding thirdparty.example.org.
	rows, total, err = tr.Page(PageQuery{
		RespMin:      -1,
		RespMax:      -1,
		InScope:      true,
		ScopeDomains: []string{"acme.com"},
		ScopeCIDRs:   []string{"10.20.30.0/24"},
	}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 9 || len(rows) != 9 {
		t.Fatalf("ScopeDomains+ScopeCIDRs got total=%d len=%d, want 9", total, len(rows))
	}
	for _, r := range rows {
		if r.Host == "thirdparty.example.org" {
			t.Fatalf("out-of-scope host %s leaked into results", r.Host)
		}
	}

	// SQL injection payload in exclusion host is safely parameterized.
	_, total, err = tr.Page(PageQuery{
		RespMin:      -1,
		RespMax:      -1,
		ExcludeHosts: []string{"' OR 1=1 --"},
	}, 0, 50)
	if err != nil {
		t.Fatalf("parameterized query failed: %v", err)
	}
	if total != 10 {
		t.Fatalf("injection payload altered total=%d, want 10", total)
	}
	_ = fmt.Sprintf("verified %d", total)
}
