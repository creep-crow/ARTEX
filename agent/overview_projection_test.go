package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/stdlib"
)

// sqlSpy records SQL queries and scanned column byte sizes executed through a
// wrapped pgx stdlib driver. Used by regression tests and benchmarks to verify
// query counts, payload-free projections, and transferred bytes against real PG.
type sqlSpy struct {
	mu           sync.Mutex
	queries      []string
	scannedBytes int64
}

func (s *sqlSpy) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = nil
	s.scannedBytes = 0
}

func (s *sqlSpy) recordQuery(q string) {
	s.mu.Lock()
	s.queries = append(s.queries, q)
	s.mu.Unlock()
}

func (s *sqlSpy) addBytes(n int64) {
	s.mu.Lock()
	s.scannedBytes += n
	s.mu.Unlock()
}

func (s *sqlSpy) snapshot() (queries []string, scannedBytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]string, len(s.queries))
	copy(cp, s.queries)
	return cp, s.scannedBytes
}

var (
	spyDriverOnce sync.Once
	spyRegistryMu sync.Mutex
	spyRegistry   = map[string]*sqlSpy{}
)

type spyDriver struct {
	base driver.Driver
}

func (d *spyDriver) Open(name string) (driver.Conn, error) {
	// name format: "<spyKey>|<dsn>"
	idx := strings.IndexByte(name, '|')
	if idx < 0 {
		return nil, fmt.Errorf("invalid spy dsn")
	}
	key, dsn := name[:idx], name[idx+1:]
	spyRegistryMu.Lock()
	spy := spyRegistry[key]
	spyRegistryMu.Unlock()
	conn, err := d.base.Open(dsn)
	if err != nil {
		return nil, err
	}
	return &spyConn{Conn: conn, spy: spy}, nil
}

type spyConn struct {
	driver.Conn
	spy *sqlSpy
}

func (c *spyConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.spy != nil {
		c.spy.recordQuery(query)
	}
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return &spyRows{Rows: rows, spy: c.spy}, nil
}

func (c *spyConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.spy != nil {
		c.spy.recordQuery(query)
	}
	ec, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return ec.ExecContext(ctx, query, args)
}

func (c *spyConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	return c.Conn.Begin() //nolint:staticcheck
}

func (c *spyConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *spyConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *spyConn) CheckNamedValue(nv *driver.NamedValue) error {
	if nvc, ok := c.Conn.(driver.NamedValueChecker); ok {
		return nvc.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

type spyRows struct {
	driver.Rows
	spy *sqlSpy
}

func (r *spyRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil {
		if err == io.EOF {
			return err
		}
		return err
	}
	if r.spy != nil {
		var n int64
		for _, v := range dest {
			switch x := v.(type) {
			case []byte:
				n += int64(len(x))
			case string:
				n += int64(len(x))
			case int64:
				n += 8
			case float64:
				n += 8
			case bool:
				n += 1
			}
		}
		r.spy.addBytes(n)
	}
	return nil
}

func openSpyDB(tb testing.TB) (*db.DB, *sqlSpy, func()) {
	tb.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		tb.Skipf("postgres DSN not configured (%v) — skipping", err)
	}
	// Ensure schema is applied via normal db.Open first.
	baseDB, err := db.Open(dsn)
	if err != nil {
		tb.Skipf("postgres unavailable (%v) — skipping", err)
	}
	baseDB.Close()

	spyDriverOnce.Do(func() {
		sql.Register("pgx-spy", &spyDriver{base: stdlib.GetDefaultDriver()})
	})
	spy := &sqlSpy{}
	key := fmt.Sprintf("%s-%p", tb.Name(), spy)
	spyRegistryMu.Lock()
	spyRegistry[key] = spy
	spyRegistryMu.Unlock()

	sqlDB, err := sql.Open("pgx-spy", key+"|"+dsn)
	if err != nil {
		tb.Fatalf("sql.Open pgx-spy: %v", err)
	}
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		tb.Skipf("postgres ping failed (%v) — skipping", err)
	}
	cleanup := func() {
		sqlDB.Close()
		spyRegistryMu.Lock()
		delete(spyRegistry, key)
		spyRegistryMu.Unlock()
	}
	return &db.DB{DB: sqlDB}, spy, cleanup
}

// seedLargeExploration creates a realistic multi-hundred-node exploration:
// ~1,000 nodes (intents, facts, findings, goals, hints) with ~4 KB JSONB
// payloads plus 30 active digests covering cold facts/intents.
func seedLargeExploration(tb testing.TB, d *db.DB) (*db.ExplorationStore, func()) {
	tb.Helper()
	expID, err := d.CreateExploration("bench exploration", "find high-impact bugs")
	if err != nil {
		tb.Fatalf("CreateExploration: %v", err)
	}
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	}
	es := d.Exploration(expID)

	bigEvidence := strings.Repeat("HTTP/1.1 200 OK\r\nX-Trace: abcdef0123456789\r\n", 95) // ~4 KB

	if _, err := es.AddGoal(map[string]any{"text": "find auth bypass", "detail": bigEvidence}, "human"); err != nil {
		cleanup()
		tb.Fatalf("AddGoal: %v", err)
	}
	if _, err := es.AddNode(db.KindHint, map[string]any{"text": "check admin api", "detail": bigEvidence}, 0, "active", "human", nil); err != nil {
		cleanup()
		tb.Fatalf("AddHint: %v", err)
	}

	// Create 200 done intents + 600 facts (3 facts per intent) + 50 findings + 10 open intents + 2 running intents.
	// Total ~864 non-digest nodes + 30 digests = ~894 nodes (plus we add 110 more facts -> >1000 nodes).
	var coldMembers []int64
	for i := 0; i < 200; i++ {
		intentID, err := es.AddNode(db.KindIntent, map[string]any{
			"summary":  fmt.Sprintf("probe endpoint /api/v1/item/%d", i),
			"evidence": bigEvidence,
		}, 5, "done", "planner", nil)
		if err != nil {
			cleanup()
			tb.Fatalf("add done intent %d: %v", i, err)
		}
		if i < 150 {
			coldMembers = append(coldMembers, intentID)
		}
		for j := 0; j < 3; j++ {
			fID, err := es.AddNode(db.KindFact, map[string]any{
				"summary":    fmt.Sprintf("observed status 403 on /api/v1/item/%d/sub/%d", i, j),
				"confidence": "confirmed",
				"evidence":   bigEvidence,
			}, 0, "confirmed", "worker", nil)
			if err != nil {
				cleanup()
				tb.Fatalf("add fact %d/%d: %v", i, j, err)
			}
			if err := es.Link(intentID, db.RelYields, fID); err != nil {
				cleanup()
				tb.Fatalf("link yields: %v", err)
			}
			if i < 150 {
				coldMembers = append(coldMembers, fID)
			}
		}
	}

	// Extra 110 standalone facts so total nodes > 1,000.
	for i := 0; i < 110; i++ {
		if _, err := es.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("extra reconnaissance fact #%d", i),
			"confidence": "inferred",
			"evidence":   bigEvidence,
		}, 0, "confirmed", "worker", nil); err != nil {
			cleanup()
			tb.Fatalf("add extra fact %d: %v", i, err)
		}
	}

	// 50 findings with 4 KB payloads.
	for i := 0; i < 50; i++ {
		if _, err := es.AddNode(db.KindFinding, map[string]any{
			"summary":   fmt.Sprintf("IDOR on /api/v1/orders/%d", i),
			"vulnclass": "idor",
			"severity":  "high",
			"evidence":  bigEvidence,
		}, 9, "confirmed", "worker", nil); err != nil {
			cleanup()
			tb.Fatalf("add finding %d: %v", i, err)
		}
	}

	// 10 open intents + 2 running intents (hot frontier).
	for i := 0; i < 10; i++ {
		if _, err := es.AddIntent(map[string]any{
			"summary":  fmt.Sprintf("open frontier intent %d", i),
			"evidence": bigEvidence,
		}, 10-i, nil, "planner"); err != nil {
			cleanup()
			tb.Fatalf("add open intent %d: %v", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := es.AddNode(db.KindIntent, map[string]any{
			"summary":  fmt.Sprintf("running intent %d", i),
			"evidence": bigEvidence,
		}, 10, "running", "planner", nil); err != nil {
			cleanup()
			tb.Fatalf("add running intent %d: %v", i, err)
		}
	}

	// 30 active digests covering 20 cold members each (600 members total).
	const digestCount = 30
	const membersPerDigest = 20
	for i := 0; i < digestCount; i++ {
		start := i * membersPerDigest
		end := start + membersPerDigest
		members := coldMembers[start:end]
		if _, err := es.AddDigest(map[string]any{
			"body":       fmt.Sprintf("Digest #%d: probed endpoints %d..%d with 403 responses.", i, start, end),
			"member_ids": map[string]any{"facts": members, "intents": []int64{}},
			"generation": 1,
			"signature":  fmt.Sprintf("sig-%d", i),
		}, members); err != nil {
			cleanup()
			tb.Fatalf("add digest %d: %v", i, err)
		}
	}

	return es, cleanup
}

func BenchmarkGraphOverview(b *testing.B) {
	d, spy, closeDB := openSpyDB(b)
	defer closeDB()
	es, cleanup := seedLargeExploration(b, d)
	defer cleanup()

	ts := NewToolSet(es, "planner")

	// Warm up once and verify basic structure.
	ov := ts.graphOverviewData()
	if ov["findings_total"] != 50 {
		b.Fatalf("findings_total=%v want 50", ov["findings_total"])
	}

	spy.reset()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ts.graphOverviewData()
	}
	b.StopTimer()

	qs, scanned := spy.snapshot()
	b.ReportMetric(float64(len(qs))/float64(b.N), "queries/op")
	b.ReportMetric(float64(scanned)/float64(b.N), "db_bytes/op")
}

func BenchmarkColdDigestsRecent(b *testing.B) {
	d, spy, closeDB := openSpyDB(b)
	defer closeDB()
	es, cleanup := seedLargeExploration(b, d)
	defer cleanup()

	spy.reset()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		shown, more := coldDigestsRecent(es, 15)
		if len(shown) != 15 || len(more) != 15 {
			b.Fatalf("unexpected digest counts: shown=%d more=%d", len(shown), len(more))
		}
	}
	b.StopTimer()

	qs, scanned := spy.snapshot()
	b.ReportMetric(float64(len(qs))/float64(b.N), "queries/op")
	b.ReportMetric(float64(scanned)/float64(b.N), "db_bytes/op")
}

func BenchmarkCompactorMaintain(b *testing.B) {
	d, spy, closeDB := openSpyDB(b)
	defer closeDB()
	es, cleanup := seedLargeExploration(b, d)
	defer cleanup()

	comp := NewCompactor(nil, "")
	// Run once to stabilize initial cold_since_round stamps so steady-state rounds are measured.
	if _, _, _, err := comp.maintain(es); err != nil {
		b.Fatalf("warmup maintain: %v", err)
	}

	spy.reset()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := comp.maintain(es); err != nil {
			b.Fatalf("maintain: %v", err)
		}
	}
	b.StopTimer()

	qs, scanned := spy.snapshot()
	b.ReportMetric(float64(len(qs))/float64(b.N), "queries/op")
	b.ReportMetric(float64(scanned)/float64(b.N), "db_bytes/op")
}

type stubCompactorProvider struct{ body string }

func (p stubCompactorProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.body)}}, "end_turn", llm.Usage{}, nil
}

func (p stubCompactorProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func isFullNodePayloadSelect(q string) bool {
	low := strings.ToLower(q)
	if !strings.Contains(low, "from exploration_nodes") {
		return false
	}
	// Selecting full JSONB payload column (not JSONB field extraction like payload->>'summary').
	// nodeCols contains ", payload," and ActiveDigests/Nodes/ListByKind all use nodeCols.
	return strings.Contains(low, ", payload,") || strings.Contains(low, " payload ")
}

func isFullGraphNodesSelect(q string) bool {
	low := strings.ToLower(q)
	return isFullNodePayloadSelect(q) && strings.Contains(low, "order by id limit")
}

func isEdgesScanQuery(q string) bool {
	low := strings.ToLower(q)
	return strings.Contains(low, "select src_id, rel, dst_id from exploration_edges")
}

func isDigestMembersQuery(q string) bool {
	low := strings.ToLower(q)
	return strings.Contains(low, "select dst_id from exploration_edges")
}

func TestPayloadFreeMetadataAndBatchedDigestQueriesRegression(t *testing.T) {
	d, spy, closeDB := openSpyDB(t)
	defer closeDB()

	// Create a source task and a child task linked to it so relatedTaskOverviews is covered too.
	srcTask, err := d.CreateTaskWithOptions("source task", "source goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create source task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(srcTask.ID) })
	srcStore := d.Exploration(srcTask.ExplorationID)

	childTask, err := d.CreateTaskWithOptions("child task", "child goal", db.TaskCreateOptions{
		SourceTaskIDs: []int64{srcTask.ID},
	})
	if err != nil {
		t.Fatalf("create child task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(childTask.ID) })
	childStore := d.Exploration(childTask.ExplorationID)

	// Seed source task with covered cold members and 3 active digests.
	var srcCold []int64
	for i := 0; i < 6; i++ {
		fID, err := srcStore.AddNode(db.KindFact, map[string]any{
			"summary":  fmt.Sprintf("src fact %d", i),
			"evidence": strings.Repeat("S", 2048),
		}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add src fact: %v", err)
		}
		srcCold = append(srcCold, fID)
	}
	for i := 0; i < 3; i++ {
		if _, err := srcStore.AddDigest(map[string]any{"body": fmt.Sprintf("src digest %d", i)}, srcCold[i*2:i*2+2]); err != nil {
			t.Fatalf("add src digest: %v", err)
		}
	}

	// Seed child task with facts, findings, intents, and 20 active digests.
	var childCold []int64
	for i := 0; i < 40; i++ {
		fID, err := childStore.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("child fact %d", i),
			"confidence": "confirmed",
			"evidence":   strings.Repeat("C", 2048),
		}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add child fact: %v", err)
		}
		childCold = append(childCold, fID)
	}
	for i := 0; i < 15; i++ {
		if _, err := childStore.AddNode(db.KindFinding, map[string]any{
			"summary":  fmt.Sprintf("child finding %d", i),
			"evidence": strings.Repeat("F", 2048),
		}, 9, "confirmed", "worker", nil); err != nil {
			t.Fatalf("add child finding: %v", err)
		}
	}
	for i := 0; i < 20; i++ {
		if _, err := childStore.AddDigest(map[string]any{
			"body": fmt.Sprintf("child digest %d", i),
		}, childCold[i*2:i*2+2]); err != nil {
			t.Fatalf("add child digest: %v", err)
		}
	}

	// 1. Compactor.maintain must NEVER select exploration_nodes.payload.
	comp := NewCompactor(stubCompactorProvider{body: "compressed summary"}, "test-model")
	spy.reset()
	if _, _, activeCount, err := comp.maintain(childStore); err != nil {
		t.Fatalf("maintain: %v", err)
	} else if activeCount != 20 {
		t.Fatalf("maintain activeDigests=%d want 20", activeCount)
	}
	qs, _ := spy.snapshot()
	for _, q := range qs {
		if isFullNodePayloadSelect(q) {
			t.Fatalf("Compactor.maintain selected full payload column: %s", q)
		}
	}

	// 2. hiddenMembersFor must NEVER select exploration_nodes.payload.
	spy.reset()
	_ = hiddenMembersFor(childStore)
	qs, _ = spy.snapshot()
	for _, q := range qs {
		if isFullNodePayloadSelect(q) {
			t.Fatalf("hiddenMembersFor selected full payload column: %s", q)
		}
	}

	// 3. Compactor.foldBlock commit-time recheck must NEVER select exploration_nodes.payload.
	extraA, _ := childStore.AddNode(db.KindFact, map[string]any{"summary": "cold A"}, 0, "confirmed", "worker", nil)
	extraB, _ := childStore.AddNode(db.KindFact, map[string]any{"summary": "cold B"}, 0, "confirmed", "worker", nil)
	g, nodeByID, err := loadColdGraph(childStore)
	if err != nil {
		t.Fatalf("loadColdGraph: %v", err)
	}
	spy.reset()
	comp.foldBlock(context.Background(), childStore, g, block{Members: []int64{extraA, extraB}}, nodeByID, map[int64]int{}, 1)
	qs, _ = spy.snapshot()
	for _, q := range qs {
		if isFullNodePayloadSelect(q) {
			t.Fatalf("Compactor.foldBlock selected full payload column: %s", q)
		}
	}

	// 4. coldDigestsRecent must execute EXACTLY 1 SQL query regardless of active digest count.
	spy.reset()
	shown, more := coldDigestsRecent(childStore, 15)
	qs, _ = spy.snapshot()
	if len(qs) != 1 {
		t.Fatalf("coldDigestsRecent executed %d queries, want 1: %v", len(qs), qs)
	}
	if len(shown) != 15 || len(more) != 6 { // 20 seeded + 1 from foldBlock = 21 total
		t.Fatalf("coldDigestsRecent returned shown=%d more=%d, want 15 and 6", len(shown), len(more))
	}

	// 5. graphOverviewData + relatedTaskOverviews:
	//    - No full-graph Nodes(1<<30) payload query
	//    - No per-digest DigestMembers N+1 queries
	//    - At most 1 exploration_edges scan per store (1 for child + 1 for source = 2 total)
	ts := NewToolSet(childStore, "planner")
	ts.SetTaskID(childTask.ID)
	spy.reset()
	ov := ts.graphOverviewData()
	qs, _ = spy.snapshot()

	edgesScans := 0
	for _, q := range qs {
		if isFullGraphNodesSelect(q) {
			t.Fatalf("graphOverviewData executed full-graph Nodes payload query: %s", q)
		}
		if isDigestMembersQuery(q) {
			t.Fatalf("graphOverviewData executed N+1 DigestMembers query: %s", q)
		}
		if isEdgesScanQuery(q) {
			edgesScans++
		}
	}
	if edgesScans > 2 {
		t.Fatalf("expected at most 2 exploration_edges scans (1 child + 1 source), got %d", edgesScans)
	}
	if ov["findings_total"] != 15 {
		t.Fatalf("findings_total=%v want 15", ov["findings_total"])
	}
	if ov["facts"] != 43 { // 1 origin fact seeded by CreateTaskWithOptions + 40 + 2
		t.Fatalf("facts=%v want 43", ov["facts"])
	}

	// Verify relatedTaskOverviews alone scans exploration_edges at most once for the 1 source store.
	spy.reset()
	rel := ts.relatedTaskOverviews()
	qs, _ = spy.snapshot()
	if len(rel) != 1 {
		t.Fatalf("expected 1 related task overview, got %d", len(rel))
	}
	relEdgeScans := 0
	for _, q := range qs {
		if isFullGraphNodesSelect(q) {
			t.Fatalf("relatedTaskOverviews executed full-graph Nodes payload query: %s", q)
		}
		if isDigestMembersQuery(q) {
			t.Fatalf("relatedTaskOverviews executed N+1 DigestMembers query: %s", q)
		}
		if isEdgesScanQuery(q) {
			relEdgeScans++
		}
	}
	if relEdgeScans > 1 {
		t.Fatalf("relatedTaskOverviews scanned exploration_edges %d times for 1 source, want <=1", relEdgeScans)
	}
}

func TestGraphOverviewOutputSemanticsAndRevival(t *testing.T) {
	d, _, closeDB := openSpyDB(t)
	defer closeDB()

	expID, err := d.CreateExploration("semantics test", "verify overview output & revival")
	if err != nil {
		t.Fatalf("CreateExploration: %v", err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// Producer intent for findings/facts lineage.
	prodIntent, err := es.AddNode(db.KindIntent, map[string]any{"summary": "producer"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 15 findings (newest 10 should appear in finding_list, newest finding without summary).
	var findingIDs []int64
	for i := 0; i < 15; i++ {
		payload := map[string]any{"summary": fmt.Sprintf("finding-%d", i)}
		if i == 14 {
			payload = map[string]any{"vulnclass": "misc"} // missing summary -> nil
		}
		id, err := es.AddNode(db.KindFinding, payload, 9, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 13 {
			_ = es.Link(prodIntent, db.RelYields, id)
		}
		findingIDs = append(findingIDs, id)
	}

	// 50 facts: oldest 25 are uncovered; newest 25 are covered by digests,
	// and the newest covered fact (index 49) is REVIVED by a live open intent derived from it.
	var factIDs []int64
	for i := 0; i < 50; i++ {
		payload := map[string]any{"summary": fmt.Sprintf("fact-%d", i)}
		if i%2 == 0 {
			payload["confidence"] = "inferred"
		}
		id, err := es.AddNode(db.KindFact, payload, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		factIDs = append(factIDs, id)
	}

	// Fold newest 25 facts (indices 25..49) into 2 active digests.
	d1, err := es.AddDigest(map[string]any{"body": "older cold digest"}, factIDs[25:38])
	if err != nil {
		t.Fatal(err)
	}
	d2, err := es.AddDigest(map[string]any{"body": "newer cold digest"}, factIDs[38:50])
	if err != nil {
		t.Fatal(err)
	}

	// Revive factIDs[49] by deriving a live open intent from it.
	liveIntent, err := es.AddIntent(map[string]any{"summary": "follow up on fact 49"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(factIDs[49], db.RelDerivedFrom, liveIntent); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(es, "planner")
	ov := ts.graphOverviewData()

	if ov["findings_total"] != 15 {
		t.Fatalf("findings_total=%v want 15", ov["findings_total"])
	}
	if ov["facts"] != 50 {
		t.Fatalf("facts=%v want 50", ov["facts"])
	}

	fl, ok := ov["finding_list"].([]map[string]any)
	if !ok || len(fl) != 10 {
		t.Fatalf("finding_list len=%d want 10", len(fl))
	}
	if fl[0]["id"] != findingIDs[14] || fl[0]["summary"] != nil {
		t.Fatalf("newest finding (missing summary) unexpected: %+v", fl[0])
	}
	if fl[1]["id"] != findingIDs[13] || fl[1]["summary"] != "finding-13" || fl[1]["from_intent"] != prodIntent {
		t.Fatalf("second newest finding unexpected: %+v", fl[1])
	}

	rf, ok := ov["recent_facts"].([]map[string]any)
	if !ok || len(rf) != 20 {
		t.Fatalf("recent_facts len=%d want 20 (window must fill past folded facts)", len(rf))
	}
	// First item must be the revived factIDs[49], followed by uncovered factIDs[24..6].
	if rf[0]["id"] != factIDs[49] {
		t.Fatalf("rf[0] id=%v want revived fact %d", rf[0]["id"], factIDs[49])
	}
	if _, hasConf := rf[0]["confidence"]; hasConf {
		t.Fatalf("fact 49 had no confidence, should be omitted: %+v", rf[0])
	}
	for i := 1; i < 20; i++ {
		wantIdx := 25 - i // 24, 23, ..., 6
		if rf[i]["id"] != factIDs[wantIdx] {
			t.Fatalf("rf[%d] id=%v want factIDs[%d]=%d", i, rf[i]["id"], wantIdx, factIDs[wantIdx])
		}
		if wantIdx%2 == 0 {
			if rf[i]["confidence"] != "inferred" {
				t.Fatalf("rf[%d] confidence=%v want inferred", i, rf[i]["confidence"])
			}
		} else if _, hasConf := rf[i]["confidence"]; hasConf {
			t.Fatalf("rf[%d] unexpected confidence: %+v", i, rf[i])
		}
	}

	cds, ok := ov["cold_digests"].([]map[string]any)
	if !ok || len(cds) != 2 {
		t.Fatalf("cold_digests=%+v want 2 entries", ov["cold_digests"])
	}
	if cds[0]["id"] != d2 || cds[0]["body"] != "newer cold digest" || cds[0]["member_count"] != 12 {
		t.Fatalf("cds[0]=%+v want d2(%d, count=12)", cds[0], d2)
	}
	if cds[1]["id"] != d1 || cds[1]["body"] != "older cold digest" || cds[1]["member_count"] != 13 {
		t.Fatalf("cds[1]=%+v want d1(%d, count=13)", cds[1], d1)
	}
}

func TestGraphOverviewSummaryJSONTypeCompatibility(t *testing.T) {
	d, spy, closeDB := openSpyDB(t)
	defer closeDB()

	expID, err := d.CreateExploration("summary compat test", "verify non-string summary JSON types in graph_overview")
	if err != nil {
		t.Fatalf("CreateExploration: %v", err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	samples := []struct {
		name        string
		payload     map[string]any
		wantSummary any
		wantJSON    string
	}{
		{name: "number", payload: map[string]any{"summary": 42, "evidence": strings.Repeat("E", 512)}, wantSummary: float64(42), wantJSON: `42`},
		{name: "boolean", payload: map[string]any{"summary": true, "evidence": strings.Repeat("E", 512)}, wantSummary: true, wantJSON: `true`},
		{name: "object", payload: map[string]any{"summary": map[string]any{"a": 1, "b": "x"}, "evidence": strings.Repeat("E", 512)}, wantSummary: map[string]any{"a": float64(1), "b": "x"}, wantJSON: `{"a":1,"b":"x"}`},
		{name: "null", payload: map[string]any{"summary": nil, "evidence": strings.Repeat("E", 512)}, wantSummary: nil, wantJSON: `null`},
		{name: "missing", payload: map[string]any{"evidence": strings.Repeat("E", 512)}, wantSummary: nil, wantJSON: `null`},
		{name: "empty_string", payload: map[string]any{"summary": "", "evidence": strings.Repeat("E", 512)}, wantSummary: "", wantJSON: `""`},
		{name: "string", payload: map[string]any{"summary": "plain text", "evidence": strings.Repeat("E", 512)}, wantSummary: "plain text", wantJSON: `"plain text"`},
	}

	findingIDs := make([]int64, len(samples))
	factIDs := make([]int64, len(samples))
	for i, tc := range samples {
		fID, err := es.AddNode(db.KindFinding, tc.payload, 9, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add finding %s: %v", tc.name, err)
		}
		findingIDs[i] = fID

		factID, err := es.AddNode(db.KindFact, tc.payload, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add fact %s: %v", tc.name, err)
		}
		factIDs[i] = factID
	}

	ts := NewToolSet(es, "planner")
	spy.reset()
	ov := ts.graphOverviewData()
	qs, _ := spy.snapshot()
	for _, q := range qs {
		if isFullGraphNodesSelect(q) {
			t.Fatalf("graphOverviewData selected full payload column: %s", q)
		}
	}

	fl, ok := ov["finding_list"].([]map[string]any)
	if !ok {
		t.Fatalf("finding_list unexpected type: %T", ov["finding_list"])
	}
	findingByID := make(map[int64]map[string]any, len(fl))
	for _, item := range fl {
		findingByID[item["id"].(int64)] = item
	}

	rf, ok := ov["recent_facts"].([]map[string]any)
	if !ok {
		t.Fatalf("recent_facts unexpected type: %T", ov["recent_facts"])
	}
	factByID := make(map[int64]map[string]any, len(rf))
	for _, item := range rf {
		factByID[item["id"].(int64)] = item
	}

	for i, tc := range samples {
		// Check finding_list item
		fItem, ok := findingByID[findingIDs[i]]
		if !ok {
			t.Fatalf("finding %s missing from finding_list", tc.name)
		}
		if !reflect.DeepEqual(fItem["summary"], tc.wantSummary) {
			t.Fatalf("finding_list[%s] summary=%#v (%T), want %#v (%T)", tc.name, fItem["summary"], fItem["summary"], tc.wantSummary, tc.wantSummary)
		}
		raw, err := json.Marshal(fItem["summary"])
		if err != nil || string(raw) != tc.wantJSON {
			t.Fatalf("finding_list[%s] json=%s (err=%v), want %s", tc.name, string(raw), err, tc.wantJSON)
		}

		// Check recent_facts item
		factItem, ok := factByID[factIDs[i]]
		if !ok {
			t.Fatalf("fact %s missing from recent_facts", tc.name)
		}
		if !reflect.DeepEqual(factItem["summary"], tc.wantSummary) {
			t.Fatalf("recent_facts[%s] summary=%#v (%T), want %#v (%T)", tc.name, factItem["summary"], factItem["summary"], tc.wantSummary, tc.wantSummary)
		}
		raw, err = json.Marshal(factItem["summary"])
		if err != nil || string(raw) != tc.wantJSON {
			t.Fatalf("recent_facts[%s] json=%s (err=%v), want %s", tc.name, string(raw), err, tc.wantJSON)
		}
	}
}
