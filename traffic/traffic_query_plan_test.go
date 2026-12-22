package traffic

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

func explainQueryPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN failed for %q: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan EXPLAIN QUERY PLAN: %v", err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN rows err: %v", err)
	}
	return strings.Join(lines, "\n")
}

func TestCoveringAndFilterIndexesCreatedIdempotently(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wantIndexes := []string{
		"idx_ex_host_ts",
		"idx_ex_host_norm",
		"idx_ex_ts_id",
		"idx_ex_static_ts",
	}
	for _, idx := range wantIndexes {
		var name string
		if err := tr.DB().QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("expected index %s to exist: %v", idx, err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-opening an existing database must upgrade/initialize idempotently.
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer tr2.Close()
	for _, idx := range wantIndexes {
		var name string
		if err := tr2.DB().QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("expected index %s after re-open: %v", idx, err)
		}
	}
}

func TestQueryPlansUseCoveringAndSeekIndexes(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seedFilterExchanges(t, tr)

	// 1. Hosts() must use the covering (host, ts DESC) index with no primary table lookup.
	hostsPlan := explainQueryPlan(t, tr.DB(), hostsQuerySQL)
	if !strings.Contains(hostsPlan, "COVERING INDEX idx_ex_host_ts") {
		t.Fatalf("Hosts() plan should use COVERING INDEX idx_ex_host_ts, got:\n%s", hostsPlan)
	}

	// 2. Page() default sort (ts DESC, id DESC) must use idx_ex_ts_id with no temp B-tree.
	pagePlan := explainQueryPlan(t, tr.DB(),
		`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
		100, 0)
	if !strings.Contains(pagePlan, "INDEX idx_ex_ts_id") {
		t.Fatalf("Page() default sort plan should use idx_ex_ts_id, got:\n%s", pagePlan)
	}
	if strings.Contains(pagePlan, "TEMP B-TREE") {
		t.Fatalf("Page() default sort plan must not use TEMP B-TREE, got:\n%s", pagePlan)
	}

	// 3. InScope exact host filter must perform an index seek via idx_ex_host_norm.
	whereInScope, argsInScope := tr.buildPageWhere(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"api.acme.com"},
	})
	inScopePlan := explainQueryPlan(t, tr.DB(), `SELECT COUNT(*) FROM exchanges`+whereInScope, argsInScope...)
	if !strings.Contains(inScopePlan, "SEARCH exchanges USING COVERING INDEX idx_ex_host_norm") {
		t.Fatalf("InScope exact host COUNT(*) plan should seek on idx_ex_host_norm, got:\n%s", inScopePlan)
	}

	// 4. InScope IPv6 exact host filter must also perform an index seek via idx_ex_host_norm.
	whereIPv6, argsIPv6 := tr.buildPageWhere(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"2001:db8::1"},
	})
	ipv6Plan := explainQueryPlan(t, tr.DB(), `SELECT COUNT(*) FROM exchanges`+whereIPv6, argsIPv6...)
	if !strings.Contains(ipv6Plan, "SEARCH exchanges USING COVERING INDEX idx_ex_host_norm") {
		t.Fatalf("InScope IPv6 host COUNT(*) plan should seek on idx_ex_host_norm, got:\n%s", ipv6Plan)
	}

	// 5. HideStatic COUNT(*) and Page() must use idx_ex_static_ts without temp B-tree.
	whereStatic, argsStatic := tr.buildPageWhere(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		HideStatic: true,
	})
	staticCountPlan := explainQueryPlan(t, tr.DB(), `SELECT COUNT(*) FROM exchanges`+whereStatic, argsStatic...)
	if !strings.Contains(staticCountPlan, "SEARCH exchanges USING COVERING INDEX idx_ex_static_ts") {
		t.Fatalf("HideStatic COUNT(*) plan should seek covering idx_ex_static_ts, got:\n%s", staticCountPlan)
	}
	staticPageArgs := append(append([]any{}, argsStatic...), 100, 0)
	staticPagePlan := explainQueryPlan(t, tr.DB(),
		`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`+whereStatic+` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
		staticPageArgs...)
	if !strings.Contains(staticPagePlan, "SEARCH exchanges USING INDEX idx_ex_static_ts") {
		t.Fatalf("HideStatic Page() plan should seek idx_ex_static_ts, got:\n%s", staticPagePlan)
	}
	if strings.Contains(staticPagePlan, "TEMP B-TREE") {
		t.Fatalf("HideStatic Page() plan must not use TEMP B-TREE, got:\n%s", staticPagePlan)
	}
}

func TestFilterEquivalenceInScopeHideStaticAndHosts(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Seed diverse edge cases: mixed-case hosts, ports, IPv6 bare/bracketed/port,
	// subdomains, CIDRs, NULL/empty hosts and content types, and all 8 static MIME prefixes.
	rows := []struct {
		id          string
		ts          int64
		host        any
		contentType any
	}{
		{"e-01", 10, "API.ACME.COM", "Application/JSON; charset=utf-8"},
		{"e-02", 20, "Api.Acme.Com:8443", "text/html"},
		{"e-03", 30, "sub.ACME.com", "IMAGE/PNG"},
		{"e-04", 40, "deep.sub.acme.com:9000", "Text/CSS; charset=utf-8"},
		{"e-05", 50, "2001:DB8::1", "font/woff2"},
		{"e-06", 60, "[2001:db8::1]", "Application/Font-Woff"},
		{"e-07", 70, "[2001:DB8::1]:8443", "application/vnd.ms-fontobject"},
		{"e-08", 80, "10.20.30.40:8080", "application/x-font-ttf"},
		{"e-09", 90, "10.20.30.41", "Audio/MPEG"},
		{"e-10", 100, "other.example.org", "VIDEO/MP4"},
		{"e-11", 110, "other.example.org", ""},
		{"e-12", 120, "", ""},
		{"e-13", 130, "api.acme.com.evil.com", "application/javascript"},
		{"e-14", 140, "notacme.com", "text/plain"},
	}
	for _, r := range rows {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/','https://x/',200,?,0,10,'')`, r.id, r.ts, r.host, r.contentType); err != nil {
			t.Fatalf("seed %s: %v", r.id, err)
		}
	}

	// HideStatic equivalence against legacy 8-clause LOWER(COALESCE(content_type,'')) LIKE predicate.
	legacyStaticPatterns := []string{
		"image/%",
		"text/css%",
		"font/%",
		"application/font-%",
		"application/vnd.ms-fontobject%",
		"application/x-font-%",
		"audio/%",
		"video/%",
	}
	legacyCond, legacyArgs := mimePatternsCondition(legacyStaticPatterns)
	var legacyNonStatic int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE NOT `+legacyCond, legacyArgs...).Scan(&legacyNonStatic); err != nil {
		t.Fatalf("legacy HideStatic count: %v", err)
	}
	gotRows, gotTotal, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, HideStatic: true}, 0, 50)
	if err != nil {
		t.Fatalf("Page(HideStatic): %v", err)
	}
	// Non-static rows: e-01, e-02, e-11, e-12, e-13, e-14 = 6.
	if gotTotal != 6 || len(gotRows) != 6 || gotTotal != legacyNonStatic {
		t.Fatalf("HideStatic got total=%d len=%d, legacy=%d, want 6", gotTotal, len(gotRows), legacyNonStatic)
	}

	// InScope exact host: matches API.ACME.COM and Api.Acme.Com:8443, NOT api.acme.com.evil.com.
	gotRows, gotTotal, err = tr.Page(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"api.acme.com"},
	}, 0, 50)
	if err != nil {
		t.Fatalf("Page(ScopeHosts): %v", err)
	}
	if gotTotal != 2 || len(gotRows) != 2 {
		t.Fatalf("ScopeHosts=[api.acme.com] got total=%d len=%d, want 2", gotTotal, len(gotRows))
	}

	// InScope IPv6 host: matches bare, bracketed, and bracketed:port case-insensitively.
	gotRows, gotTotal, err = tr.Page(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"2001:db8::1"},
	}, 0, 50)
	if err != nil {
		t.Fatalf("Page(ScopeHosts IPv6): %v", err)
	}
	if gotTotal != 3 || len(gotRows) != 3 {
		t.Fatalf("ScopeHosts=[2001:db8::1] got total=%d len=%d, want 3", gotTotal, len(gotRows))
	}

	// InScope domain: matches e-01..e-04 (4 rows), NOT api.acme.com.evil.com or notacme.com.
	gotRows, gotTotal, err = tr.Page(PageQuery{
		RespMin:      -1,
		RespMax:      -1,
		InScope:      true,
		ScopeDomains: []string{"ACME.COM"},
	}, 0, 50)
	if err != nil {
		t.Fatalf("Page(ScopeDomains): %v", err)
	}
	if gotTotal != 4 || len(gotRows) != 4 {
		t.Fatalf("ScopeDomains=[ACME.COM] got total=%d len=%d, want 4", gotTotal, len(gotRows))
	}

	// InScope CIDR: matches 10.20.30.40:8080 and 10.20.30.41 (2 rows).
	gotRows, gotTotal, err = tr.Page(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeCIDRs: []string{"10.20.30.0/24"},
	}, 0, 50)
	if err != nil {
		t.Fatalf("Page(ScopeCIDRs): %v", err)
	}
	if gotTotal != 2 || len(gotRows) != 2 {
		t.Fatalf("ScopeCIDRs=[10.20.30.0/24] got total=%d len=%d, want 2", gotTotal, len(gotRows))
	}

	// Hosts() returns distinct hosts ordered by most recent ts DESC with accurate counts.
	hosts, err := tr.Hosts()
	if err != nil {
		t.Fatalf("Hosts(): %v", err)
	}
	if len(hosts) == 0 || hosts[0].Host != "notacme.com" || hosts[0].Count != 1 {
		t.Fatalf("Hosts()[0] = %+v, want notacme.com count=1", hosts)
	}
	var otherCount int
	for _, h := range hosts {
		if h.Host == "other.example.org" {
			otherCount = h.Count
		}
	}
	if otherCount != 2 {
		t.Fatalf("Hosts() count for other.example.org = %d, want 2", otherCount)
	}
}

func TestReadPollsServeWALSnapshotWithoutBlockingOnFlush(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.qmu.Lock()
	tr.flushInterval = 10 * time.Second
	tr.batchSize = 100
	tr.qmu.Unlock()

	// Commit one baseline exchange synchronously so WAL snapshot is non-empty.
	tr.record(newFlow("committed.example.com", "GET", "/baseline", nil, []byte("ok")))

	// Stall the background writer by holding t.wmu.Lock(), then enqueue new writes.
	tr.wmu.Lock()
	s := &sink{t: tr}
	for i := 0; i < 5; i++ {
		s.Response(newFlow("queued.example.com", "GET", fmt.Sprintf("/pending/%d", i), nil, []byte("pending")))
	}

	// Page(), Hosts(), and Count() must return immediately from the committed WAL snapshot
	// instead of blocking on Flush() while the writer is paused.
	done := make(chan error, 1)
	go func() {
		rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 50)
		if err != nil {
			done <- fmt.Errorf("Page: %w", err)
			return
		}
		if total != 1 || len(rows) != 1 || rows[0].Host != "committed.example.com" {
			done <- fmt.Errorf("Page got total=%d rows=%+v, want 1 committed row", total, rows)
			return
		}
		hosts, err := tr.Hosts()
		if err != nil {
			done <- fmt.Errorf("Hosts: %w", err)
			return
		}
		if len(hosts) != 1 || hosts[0].Host != "committed.example.com" {
			done <- fmt.Errorf("Hosts got %+v, want committed.example.com", hosts)
			return
		}
		cnt, err := tr.Count()
		if err != nil {
			done <- fmt.Errorf("Count: %w", err)
			return
		}
		if cnt != 1 {
			done <- fmt.Errorf("Count got %d, want 1", cnt)
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		tr.wmu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(1 * time.Second):
		tr.wmu.Unlock()
		t.Fatal("Page/Hosts/Count blocked while background writer was stalled (unexpected Flush)")
	}

	// Destructive DeleteHost must still flush queued writes before deleting so no queued
	// records for queued.example.com reappear afterwards.
	deleted, err := tr.DeleteHost("queued.example.com")
	if err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	if deleted != 5 {
		t.Fatalf("DeleteHost deleted=%d, want 5 flushed queued rows", deleted)
	}
	cnt, err := tr.Count()
	if err != nil || cnt != 1 {
		t.Fatalf("Count after DeleteHost = %d err=%v, want 1", cnt, err)
	}
}

func TestPageQueryHasFilters(t *testing.T) {
	unfiltered := PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "desc"}
	if unfiltered.HasFilters() {
		t.Fatalf("expected default PageQuery to have HasFilters() == false")
	}
	if (PageQuery{RespMin: -1, RespMax: -1, Host: "  ", MimeTypes: []string{"", " "}}).HasFilters() {
		t.Fatalf("expected whitespace-only PageQuery to have HasFilters() == false")
	}
	filteredCases := []struct {
		name string
		q    PageQuery
	}{
		{"host", PageQuery{RespMin: -1, RespMax: -1, Host: "acme"}},
		{"method", PageQuery{RespMin: -1, RespMax: -1, Method: "POST"}},
		{"query", PageQuery{RespMin: -1, RespMax: -1, Query: "login"}},
		{"body", PageQuery{RespMin: -1, RespMax: -1, Body: "secret"}},
		{"path", PageQuery{RespMin: -1, RespMax: -1, Path: "/api"}},
		{"status", PageQuery{RespMin: -1, RespMax: -1, Status: "4xx"}},
		{"resp_min", PageQuery{RespMin: 0, RespMax: -1}},
		{"resp_max", PageQuery{RespMin: -1, RespMax: 1024}},
		{"hide_static", PageQuery{RespMin: -1, RespMax: -1, HideStatic: true}},
		{"in_scope", PageQuery{RespMin: -1, RespMax: -1, InScope: true}},
		{"mime", PageQuery{RespMin: -1, RespMax: -1, MimeTypes: []string{"json"}}},
		{"exclude_host", PageQuery{RespMin: -1, RespMax: -1, ExcludeHosts: []string{"cdn"}}},
		{"exclude_path", PageQuery{RespMin: -1, RespMax: -1, ExcludePaths: []string{"/health"}}},
		{"exclude_status", PageQuery{RespMin: -1, RespMax: -1, ExcludeStatus: []string{"304"}}},
		{"exclude_mime", PageQuery{RespMin: -1, RespMax: -1, ExcludeMimes: []string{"image"}}},
	}
	for _, tc := range filteredCases {
		if !tc.q.HasFilters() {
			t.Errorf("expected HasFilters() == true for %s", tc.name)
		}
	}
}

func BenchmarkTrafficQueries100k(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()

	const totalRows = 100000
	hosts := []string{
		"api.acme.com", "www.acme.com", "cdn.acme.com", "auth.acme.com",
		"static.acme.com", "img.acme.com", "admin.acme.com", "billing.acme.com",
		"docs.acme.com", "telemetry.example.org",
	}
	mimes := []string{
		"application/json", "text/html; charset=utf-8", "application/javascript",
		"image/png", "text/css", "font/woff2", "video/mp4", "text/plain",
	}

	tx, err := tr.DB().Begin()
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/v1/item','https://example/v1/item',200,?,0,512,'')`)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < totalRows; i++ {
		ts := int64(1700000000 + i/10)
		id := fmt.Sprintf("%d-%06d", ts, i)
		h := hosts[i%len(hosts)]
		if i == 50000 {
			h = "rare-target.acme.com"
		}
		ct := mimes[i%len(mimes)]
		if _, err := stmt.Exec(id, ts, h, ct); err != nil {
			b.Fatal(err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}

	b.Run("Hosts_Indexed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := tr.Hosts(); err != nil {
				b.Fatal(err)
			}
		}
	})

	whereHideStatic, argsHideStatic := tr.buildPageWhere(PageQuery{RespMin: -1, RespMax: -1, HideStatic: true})
	b.Run("HideStatic_Count_Indexed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			var n int
			if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`+whereHideStatic, argsHideStatic...).Scan(&n); err != nil {
				b.Fatal(err)
			}
		}
	})

	whereInScope, argsInScope := tr.buildPageWhere(PageQuery{
		RespMin:    -1,
		RespMax:    -1,
		InScope:    true,
		ScopeHosts: []string{"rare-target.acme.com"},
	})
	b.Run("InScope_Count_Indexed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			var n int
			if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`+whereInScope, argsInScope...).Scan(&n); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Page0_DefaultSort_Indexed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 100); err != nil {
				b.Fatal(err)
			}
		}
	})

	// Drop the new indexes to measure baseline (before) latency on the exact same 100k dataset.
	for _, drop := range []string{
		`DROP INDEX IF EXISTS idx_ex_host_ts`,
		`DROP INDEX IF EXISTS idx_ex_host_norm`,
		`DROP INDEX IF EXISTS idx_ex_ts_id`,
		`DROP INDEX IF EXISTS idx_ex_static_ts`,
	} {
		if _, err := tr.DB().Exec(drop); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("Hosts_Baseline", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := tr.Hosts(); err != nil {
				b.Fatal(err)
			}
		}
	})

	legacyStaticCond, legacyStaticArgs := mimePatternsCondition([]string{
		"image/%", "text/css%", "font/%", "application/font-%",
		"application/vnd.ms-fontobject%", "application/x-font-%", "audio/%", "video/%",
	})
	b.Run("HideStatic_Count_Baseline", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			var n int
			if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE NOT `+legacyStaticCond, legacyStaticArgs...).Scan(&n); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("InScope_Count_Baseline", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			var n int
			if err := tr.DB().QueryRow(
				`SELECT COUNT(*) FROM exchanges WHERE (LOWER(COALESCE(host,'')) = ? OR LOWER(COALESCE(host,'')) LIKE ?)`,
				"rare-target.acme.com", "rare-target.acme.com:%",
			).Scan(&n); err != nil {
				b.Fatal(err)
			}
		}
	})
}
