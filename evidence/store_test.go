package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func evidenceFixture(t *testing.T) (*Store, db.RecordFindingInput, string) {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for evidence integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	task, err := pg.CreateTask("evidence integration "+t.Name(), "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.DeleteFindingsByTask(task.ID); pg.DeleteTask(task.ID) })
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	store := New(pg, tr, filepath.Join(dir, "evidence"))
	in := db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test", VulnClass: "TEST", Name: "Evidence fixture", Severity: "low", Summary: "local test"}
	return store, in, dir
}

func seedExchange(t *testing.T, s *Store, id string, body []byte, spill bool) {
	t.Helper()
	var blob any
	inline := body
	if spill {
		sum := sha256.Sum256(body)
		hash := hex.EncodeToString(sum[:])
		blob = hash
		path := filepath.Join(filepath.Dir(s.Dir), "traffic", "_blobs", "sha256", hash[:2], hash+".bin")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		inline = []byte("TRUNCATED PREVIEW")
	}
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'fixture.local','POST','/test',?,200,'application/octet-stream',2,?,'')`, id, time.Now().Unix(), "https://fixture.local/"+id, len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?, ?,?,?)`, id, "POST /test HTTP/1.1\nHost: fixture.local\n", []byte("{}"), "HTTP 200\nContent-Type: application/octet-stream\n", inline, blob)
	if err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceBindingLifecycle(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	large := bytes.Repeat([]byte{0, 1, 2, 255, 'a', 'b'}, 180000)
	for i := range 3 {
		seedExchange(t, s, fmt.Sprint(i), large, i == 2)
	}
	refs := []db.TrafficRef{{TrafficID: "0", Role: "baseline", Note: "normal"}, {TrafficID: "1", Role: "proof", Note: "proof"}, {TrafficID: "2", Role: "verification", Note: "binary"}}
	r, err := s.Record(ctx, in, refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Traffic.Bindings) != 3 || r.Traffic.Version != 1 {
		t.Fatalf("record=%+v", r)
	}
	again, err := s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "1", Note: "must not overwrite"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Bindings) != 3 || again.Version != 1 || again.Bindings[1].Note != "proof" {
		t.Fatalf("duplicate changed bindings: %+v", again)
	}
	other, err := s.Record(ctx, in, []db.TrafficRef{refs[2]})
	if err != nil {
		t.Fatal(err)
	}
	if other.Traffic.Bindings[0].SnapshotID != r.Traffic.Bindings[2].SnapshotID {
		t.Fatal("snapshot was not shared")
	}
	if _, err = s.Traffic.DeleteHost("fixture.local"); err != nil {
		t.Fatal(err)
	}
	for _, binding := range r.Traffic.Bindings {
		if err = s.WithBinding(ctx, r.FindingID, binding.ID, func(b db.FindingTrafficBinding) error {
			f, _, err := s.OpenBody(b.Snapshot, "response")
			if err != nil {
				return err
			}
			defer f.Close()
			got, err := io.ReadAll(f)
			if !bytes.Equal(got, large) {
				t.Fatal("body was truncated/changed")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	v := again.Version
	if _, err = s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "report", &v); err != nil {
		t.Fatal(err)
	}
	note := "updated"
	if err = s.DB.EditFindingTraffic(ctx, r.FindingID, again.Bindings[0].ID, v, nil, &note, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "stale report", &v); !errors.Is(err, db.ErrEvidenceConflict) {
		t.Fatalf("stale report: %v", err)
	}
	f, err := s.DB.GetFinding(r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Report != "report" || f.EvidenceVersion == f.ReportEvidenceVersion || f.TrafficCount != 3 {
		t.Fatalf("finding versions: %+v", f)
	}
	if err = s.DB.EditFindingTraffic(ctx, r.FindingID, again.Bindings[0].ID, v, nil, nil, true, nil); !errors.Is(err, db.ErrEvidenceConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if _, err = s.DB.SetFindingReportByNodeID(r.NodeID, "legacy report"); err != nil {
		t.Fatal(err)
	}
	f, err = s.DB.GetFinding(r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.ReportEvidenceVersion != -1 {
		t.Fatal("legacy write claimed current evidence")
	}
	if _, err = s.DB.DeleteFinding(r.FindingID); err != nil {
		t.Fatal(err)
	}
	if err = s.Collect(ctx, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.WithBinding(ctx, other.FindingID, other.Traffic.Bindings[0].ID, func(b db.FindingTrafficBinding) error {
		f, _, err := s.OpenBody(b.Snapshot, "response")
		if f != nil {
			f.Close()
		}
		return err
	}); err != nil {
		t.Fatal("GC removed shared body:", err)
	}
}

func TestEvidenceAtomicFailuresAndLegacy(t *testing.T) {
	s, in, dir := evidenceFixture(t)
	ctx := context.Background()
	seedExchange(t, s, "valid", []byte("OK"), false)
	counts := func() (findings, nodes int) {
		s.DB.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, in.TaskID).Scan(&findings)
		s.DB.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'`, in.ExplorationID).Scan(&nodes)
		return
	}
	for _, kind := range []string{"missing_id", "missing_body", "disk_failure", "database_failure"} {
		t.Run(kind, func(t *testing.T) {
			input := in
			refs := []db.TrafficRef{{TrafficID: "valid"}, {TrafficID: "absent"}}
			local := *s
			switch kind {
			case "missing_body":
				seedExchange(t, s, "broken", []byte("more than preview"), false)
				s.Traffic.DB().Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id='broken'`, []byte("x"))
				refs = []db.TrafficRef{{TrafficID: "valid"}, {TrafficID: "broken"}}
			case "disk_failure":
				local.Dir = filepath.Join(dir, "file-not-dir")
				if err := os.WriteFile(local.Dir, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				refs = refs[:1]
			case "database_failure":
				input.AssetIDs = []int64{9223372036854775807}
				refs = refs[:1]
			}
			if _, err := local.Record(ctx, input, refs); err == nil {
				t.Fatal("expected failure")
			}
			if f, n := counts(); f != 0 || n != 0 {
				t.Fatalf("partial record: findings=%d nodes=%d", f, n)
			}
		})
	}
	legacy := filepath.Join(dir, "traffic", "legacy")
	os.MkdirAll(legacy, 0o700)
	os.WriteFile(filepath.Join(legacy, "request.http"), []byte("GET / HTTP/1.1\nHost: old.local\n"), 0o600)
	os.WriteFile(filepath.Join(legacy, "response.http"), []byte("HTTP 200\n\nlegacy body"), 0o600)
	_, err := s.Traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('old',1,'old.local','GET','/','http://old.local/',200,'text/plain',0,11,'legacy')`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Record(ctx, in, []db.TrafficRef{{TrafficID: "old"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Record(ctx, in, nil); err != nil {
		t.Fatal("legacy no-traffic report failed:", err)
	}
}

func TestEvidenceConcurrentBindAndDelete(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedExchange(t, s, "race", bytes.Repeat([]byte("large"), 90000), true)
	r, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 8 {
		wg.Go(func() {
			_, err := s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "race"}})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.DB.GetFindingTraffic(ctx, r.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 1 || list.Version != 1 {
		t.Fatalf("concurrent duplicates: %+v", list)
	}
	// Race a new capture copy with source deletion: either the full copy commits
	// or nothing does. An already-bound snapshot remains readable in both cases.
	wg.Add(2)
	go func() { defer wg.Done(); s.Bind(ctx, r.FindingID, []db.TrafficRef{{TrafficID: "race"}}) }()
	go func() { defer wg.Done(); s.Traffic.DeleteHost("fixture.local") }()
	wg.Wait()
	if err = s.WithBinding(ctx, r.FindingID, list.Bindings[0].ID, func(b db.FindingTrafficBinding) error {
		f, _, err := s.OpenBody(b.Snapshot, "response")
		if f != nil {
			f.Close()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceGCGraceAndActiveRestore(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedExchange(t, s, "gc", []byte("unique unreferenced gc body"), false)
	f, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "gc"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := f.Traffic.Bindings[0].Snapshot
	archive := t.TempDir()
	if err = s.CopySnapshots(ctx, []db.TrafficEvidenceSnapshot{snap}, archive); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err = s.Collect(ctx, now); err != nil {
		t.Fatal(err)
	}
	path, err := hashPath(s.Dir, snap.RespHash)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Collect(ctx, now.Add(23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("GC grace ignored", err)
	}
	if err = s.Collect(ctx, now.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan was not collected", err)
	}
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- s.WithInstalledSnapshots(ctx, []db.TrafficEvidenceSnapshot{snap}, archive, func() error { close(entered); <-release; return nil })
	}()
	<-entered
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	err = s.Collect(short, now.Add(72*time.Hour))
	cancel()
	close(release)
	if err == nil {
		t.Fatal("GC entered during active restore")
	}
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal("active restore lost body", err)
	}
	// A portable package cannot substitute metadata while retaining its old ID.
	bad := snap
	bad.URL = "http://tampered.local/"
	if err = s.InstallSnapshots(ctx, []db.TrafficEvidenceSnapshot{bad}, archive); err == nil {
		t.Fatal("accepted tampered snapshot")
	}
}

func TestStageFindingsExport(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()

	// Empty findings slice returns early without error.
	if err := s.StageFindingsExport(ctx, nil, t.TempDir(), true); err != nil {
		t.Fatalf("empty export failed: %v", err)
	}
	if err := s.StageFindingsExport(ctx, []*db.DBFinding{}, t.TempDir(), true); err != nil {
		t.Fatalf("empty slice export failed: %v", err)
	}

	bodies := [][]byte{
		[]byte("response body zero"),
		bytes.Repeat([]byte{0, 1, 2, 255, 'x', 'y'}, 4096),
		[]byte("response body two"),
	}
	for i, body := range bodies {
		seedExchange(t, s, fmt.Sprintf("exp-%d", i), body, i == 1)
	}

	// Finding with zero bindings.
	zeroRec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	zeroVer := zeroRec.Traffic.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, zeroRec.NodeID, "report-zero", &zeroVer); err != nil {
		t.Fatal(err)
	}

	// Finding with multiple ordered bindings (then reordered).
	refs := []db.TrafficRef{
		{TrafficID: "exp-0", Role: "baseline", Note: "first"},
		{TrafficID: "exp-1", Role: "proof", Note: "second"},
		{TrafficID: "exp-2", Role: "verification", Note: "third"},
	}
	multiRec, err := s.Record(ctx, in, refs)
	if err != nil {
		t.Fatal(err)
	}
	reordered := []int64{
		multiRec.Traffic.Bindings[2].ID,
		multiRec.Traffic.Bindings[0].ID,
		multiRec.Traffic.Bindings[1].ID,
	}
	if err := s.DB.EditFindingTraffic(ctx, multiRec.FindingID, 0, multiRec.Traffic.Version, nil, nil, false, reordered); err != nil {
		t.Fatal(err)
	}
	updatedTraffic, err := s.DB.GetFindingTraffic(ctx, multiRec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	multiVer := updatedTraffic.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, multiRec.NodeID, "report-multi", &multiVer); err != nil {
		t.Fatal(err)
	}

	// Stage in explicit slice order [multi, zero] with copyBodies=true.
	stagedList := []*db.DBFinding{
		{ID: multiRec.FindingID},
		{ID: zeroRec.FindingID},
	}
	dest := t.TempDir()
	if err := s.StageFindingsExport(ctx, stagedList, dest, true); err != nil {
		t.Fatalf("StageFindingsExport failed: %v", err)
	}

	gotMulti := stagedList[0]
	if gotMulti.ID != multiRec.FindingID || gotMulti.Report != "report-multi" {
		t.Fatalf("unexpected multi finding metadata: %+v", gotMulti)
	}
	if gotMulti.EvidenceVersion != multiVer || gotMulti.ReportEvidenceVersion != multiVer {
		t.Fatalf("unexpected multi versions: evidence=%d report=%d want=%d", gotMulti.EvidenceVersion, gotMulti.ReportEvidenceVersion, multiVer)
	}
	if gotMulti.TrafficCount != 3 || len(gotMulti.TrafficBindings) != 3 {
		t.Fatalf("expected 3 bindings, got count=%d len=%d", gotMulti.TrafficCount, len(gotMulti.TrafficBindings))
	}
	for i, wantID := range reordered {
		if gotMulti.TrafficBindings[i].ID != wantID {
			t.Fatalf("binding[%d].ID = %d, want %d", i, gotMulti.TrafficBindings[i].ID, wantID)
		}
	}

	// Verify copied body files pass SHA-256 and length verification via OpenBody and verifyFile outside any DB tx.
	exportStore := New(nil, nil, dest)
	wantBodies := [][]byte{bodies[2], bodies[0], bodies[1]}
	for i, b := range gotMulti.TrafficBindings {
		for _, side := range []string{"request", "response"} {
			f, length, err := exportStore.OpenBody(b.Snapshot, side)
			if err != nil {
				t.Fatalf("OpenBody(%d, %s) failed: %v", i, side, err)
			}
			gotBytes, readErr := io.ReadAll(f)
			closeErr := f.Close()
			if readErr != nil || closeErr != nil {
				t.Fatalf("reading staged body failed: read=%v close=%v", readErr, closeErr)
			}
			hash := b.Snapshot.ReqHash
			if side == "response" {
				hash = b.Snapshot.RespHash
				if !bytes.Equal(gotBytes, wantBodies[i]) {
					t.Fatalf("binding[%d] response body mismatch", i)
				}
			}
			p, err := hashPath(dest, hash)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyFile(p, hash, length); err != nil {
				t.Fatalf("verifyFile(%s) failed: %v", side, err)
			}
		}
	}

	gotZero := stagedList[1]
	if gotZero.ID != zeroRec.FindingID || gotZero.Report != "report-zero" {
		t.Fatalf("unexpected zero finding metadata: %+v", gotZero)
	}
	if gotZero.TrafficBindings == nil || len(gotZero.TrafficBindings) != 0 || gotZero.TrafficCount != 0 {
		t.Fatalf("expected non-nil empty TrafficBindings, got %#v count=%d", gotZero.TrafficBindings, gotZero.TrafficCount)
	}

	// Missing finding ID returns db.ErrFindingNotFound.
	missingErr := s.StageFindingsExport(ctx, []*db.DBFinding{
		{ID: multiRec.FindingID},
		{ID: 9223372036854775807},
	}, t.TempDir(), false)
	if !errors.Is(missingErr, db.ErrFindingNotFound) {
		t.Fatalf("expected db.ErrFindingNotFound, got %v", missingErr)
	}
}

func TestStageFindingsExportConcurrency(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()

	seedExchange(t, s, "conc-0", bytes.Repeat([]byte("evidence-payload"), 16384), true)
	rec, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "conc-0", Role: "proof", Note: "concurrent"}})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Holding the global advisory lock (active write/GC) must not block StageFindingsExport.
	entered, release, txDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		txDone <- s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	exportCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	exportErr := s.StageFindingsExport(exportCtx, []*db.DBFinding{{ID: rec.FindingID}}, t.TempDir(), true)
	cancel()
	close(release)
	if err := <-txDone; err != nil {
		t.Fatalf("WithEvidenceTx failed: %v", err)
	}
	if exportErr != nil {
		t.Fatalf("StageFindingsExport blocked or failed while WithEvidenceTx was held: %v", exportErr)
	}

	// 2. Concurrent StageFindingsExport (with copyBodies=true) must not block Store.Record or SetFindingStatusWithNotify.
	var wg sync.WaitGroup
	errs := make(chan error, 30)

	for range 4 {
		wg.Go(func() {
			for range 5 {
				f := []*db.DBFinding{{ID: rec.FindingID}}
				callCtx, c := context.WithTimeout(ctx, 10*time.Second)
				err := s.StageFindingsExport(callCtx, f, t.TempDir(), true)
				c()
				if err != nil {
					errs <- fmt.Errorf("StageFindingsExport: %w", err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for i := range 5 {
			callCtx, c := context.WithTimeout(ctx, 10*time.Second)
			_, err := s.Record(callCtx, in, []db.TrafficRef{{TrafficID: "conc-0", Role: "supporting", Note: fmt.Sprintf("w-%d", i)}})
			c()
			if err != nil {
				errs <- fmt.Errorf("Record: %w", err)
				return
			}
		}
	})
	wg.Go(func() {
		statuses := []string{db.FindingConfirmed, db.FindingInProgress, db.FindingResolved, db.FindingConfirmed, db.FindingPending}
		for _, st := range statuses {
			callCtx, c := context.WithTimeout(ctx, 10*time.Second)
			_, found, _, err := s.DB.SetFindingStatusWithNotify(callCtx, rec.FindingID, st)
			c()
			if err != nil || !found {
				errs <- fmt.Errorf("SetFindingStatusWithNotify(%s): found=%v err=%w", st, found, err)
				return
			}
		}
	})

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// 3. Field-version consistency under concurrent atomic multi-field transitions.
	// A writer atomically advances a synthetic finding's metadata, report, versions,
	// and binding note together in one transaction; concurrent StageFindingsExport
	// and StageFindingsExportQuery readers must never observe fields from two
	// different versions mixed in the same exported finding.
	statuses := []string{db.FindingPending, db.FindingInProgress, db.FindingConfirmed, db.FindingResolved}
	severities := []string{db.SeverityLow, db.SeverityMedium, db.SeverityHigh, db.SeverityCritical}

	seedExchange(t, s, "conc-ver", []byte("versioned-evidence-body"), false)
	verRec, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "conc-ver", Role: "proof", Note: "binding-v0"}})
	if err != nil {
		t.Fatal(err)
	}
	verBindingID := verRec.Traffic.Bindings[0].ID

	applyVersion := func(k int64) error {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		st := statuses[k%int64(len(statuses))]
		sev := severities[k%int64(len(severities))]
		if _, err := tx.ExecContext(ctx, `UPDATE findings
SET name=$2, status=$3, severity=$4, summary=$5, report=$6, evidence_version=$7, report_evidence_version=$7
WHERE id=$1`, verRec.FindingID, fmt.Sprintf("finding-v%d", k), st, sev, fmt.Sprintf("summary-v%d", k), fmt.Sprintf("report-v%d", k), k); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding_traffic_bindings SET note=$2 WHERE id=$1`, verBindingID, fmt.Sprintf("binding-v%d", k)); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := applyVersion(0); err != nil {
		t.Fatalf("seed version 0: %v", err)
	}

	assertConsistent := func(source string, f *db.DBFinding) error {
		k := f.EvidenceVersion
		if f.ReportEvidenceVersion != k {
			return fmt.Errorf("%s: ReportEvidenceVersion=%d != EvidenceVersion=%d", source, f.ReportEvidenceVersion, k)
		}
		wantName := fmt.Sprintf("finding-v%d", k)
		wantStatus := statuses[k%int64(len(statuses))]
		wantSeverity := severities[k%int64(len(severities))]
		wantSummary := fmt.Sprintf("summary-v%d", k)
		wantReport := fmt.Sprintf("report-v%d", k)
		wantNote := fmt.Sprintf("binding-v%d", k)
		if f.Name != wantName || f.Status != wantStatus || f.Severity != wantSeverity || f.Summary != wantSummary || f.Report != wantReport {
			return fmt.Errorf("%s: mixed snapshot at version %d: got name=%q status=%q severity=%q summary=%q report=%q; want name=%q status=%q severity=%q summary=%q report=%q",
				source, k, f.Name, f.Status, f.Severity, f.Summary, f.Report, wantName, wantStatus, wantSeverity, wantSummary, wantReport)
		}
		if f.TrafficCount != 1 || len(f.TrafficBindings) != 1 || f.TrafficBindings[0].Note != wantNote {
			return fmt.Errorf("%s: binding mismatch at version %d: count=%d len=%d bindings=%+v want note=%q",
				source, k, f.TrafficCount, len(f.TrafficBindings), f.TrafficBindings, wantNote)
		}
		return nil
	}

	const transitions = 40
	var verWG sync.WaitGroup
	verErrs := make(chan error, 64)
	writerDone := make(chan struct{})

	verWG.Go(func() {
		defer close(writerDone)
		for k := int64(1); k <= transitions; k++ {
			if err := applyVersion(k); err != nil {
				verErrs <- fmt.Errorf("applyVersion(%d): %w", k, err)
				return
			}
		}
	})
	for range 2 {
		verWG.Go(func() {
			for {
				stale := []*db.DBFinding{{
					ID:       verRec.FindingID,
					Name:     "stale-name",
					Status:   "stale-status",
					Severity: "stale-severity",
					Summary:  "stale-summary",
					Report:   "stale-report",
				}}
				callCtx, c := context.WithTimeout(ctx, 10*time.Second)
				err := s.StageFindingsExport(callCtx, stale, t.TempDir(), false)
				c()
				if err != nil {
					verErrs <- fmt.Errorf("StageFindingsExport consistency: %w", err)
					return
				}
				if err := assertConsistent("StageFindingsExport", stale[0]); err != nil {
					verErrs <- err
					return
				}
				select {
				case <-writerDone:
					return
				default:
				}
			}
		})
		verWG.Go(func() {
			for {
				callCtx, c := context.WithTimeout(ctx, 10*time.Second)
				list, err := s.StageFindingsExportQuery(callCtx, db.FindingFilter{}, []int64{verRec.FindingID}, t.TempDir(), false)
				c()
				if err != nil {
					verErrs <- fmt.Errorf("StageFindingsExportQuery consistency: %w", err)
					return
				}
				if len(list) != 1 {
					verErrs <- fmt.Errorf("StageFindingsExportQuery returned %d findings, want 1", len(list))
					return
				}
				if err := assertConsistent("StageFindingsExportQuery", list[0]); err != nil {
					verErrs <- err
					return
				}
				select {
				case <-writerDone:
					return
				default:
				}
			}
		})
	}

	verWG.Wait()
	close(verErrs)
	for err := range verErrs {
		t.Fatal(err)
	}
}

func TestStageFindingsExportSnapshotConsistency(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()

	seedExchange(t, s, "snap-1", []byte("snap-body-1"), false)
	seedExchange(t, s, "snap-2", []byte("snap-body-2"), false)

	rec, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "snap-1", Role: "proof", Note: "note-v1"}})
	if err != nil {
		t.Fatal(err)
	}
	v1 := rec.Traffic.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, rec.NodeID, "report-v1", &v1); err != nil {
		t.Fatal(err)
	}

	// Simulate a caller that fetched findings before a concurrent update.
	staleList, err := s.DB.ListFindingsForExport(db.FindingFilter{}, []int64{rec.FindingID})
	if err != nil {
		t.Fatal(err)
	}
	if len(staleList) != 1 || staleList[0].Status != db.FindingPending {
		t.Fatalf("unexpected initial export list: %+v", staleList)
	}

	// Mutate metadata, status, severity, report, and traffic bindings after the list read.
	if _, err := s.DB.SetFindingName(rec.FindingID, "Updated Finding V2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SetFindingSeverity(rec.FindingID, db.SeverityCritical); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SetFindingStatus(rec.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	bound, err := s.Bind(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "snap-2", Role: "verification", Note: "note-v2"}})
	if err != nil {
		t.Fatal(err)
	}
	v2 := bound.Version
	if _, err := s.DB.SetFindingReportVersionByNodeID(ctx, rec.NodeID, "report-v2", &v2); err != nil {
		t.Fatal(err)
	}

	// StageFindingsExport must refresh every field from the same REPEATABLE READ
	// snapshot so stale pre-fetched status/name/severity are never paired with v2 report.
	if err := s.StageFindingsExport(ctx, staleList, t.TempDir(), false); err != nil {
		t.Fatalf("StageFindingsExport failed: %v", err)
	}
	got := staleList[0]
	if got.Name != "Updated Finding V2" || got.Severity != db.SeverityCritical || got.Status != db.FindingConfirmed ||
		got.Report != "report-v2" || got.EvidenceVersion != v2 || got.ReportEvidenceVersion != v2 ||
		got.TrafficCount != 2 || len(got.TrafficBindings) != 2 {
		t.Fatalf("StageFindingsExport left stale fields: %+v", got)
	}

	// StageFindingsExportQuery must evaluate filter predicates and load bindings in one snapshot.
	pendingList, err := s.StageFindingsExportQuery(ctx, db.FindingFilter{
		TaskID: fmt.Sprintf("%d", in.TaskID),
		Status: db.FindingPending,
	}, nil, t.TempDir(), false)
	if err != nil {
		t.Fatalf("StageFindingsExportQuery(pending) failed: %v", err)
	}
	if len(pendingList) != 0 {
		t.Fatalf("expected 0 pending findings, got %d", len(pendingList))
	}

	confirmedList, err := s.StageFindingsExportQuery(ctx, db.FindingFilter{
		TaskID: fmt.Sprintf("%d", in.TaskID),
		Status: db.FindingConfirmed,
	}, nil, t.TempDir(), false)
	if err != nil {
		t.Fatalf("StageFindingsExportQuery(confirmed) failed: %v", err)
	}
	if len(confirmedList) != 1 || confirmedList[0].Name != "Updated Finding V2" ||
		confirmedList[0].Report != "report-v2" || confirmedList[0].TrafficCount != 2 || len(confirmedList[0].TrafficBindings) != 2 {
		t.Fatalf("StageFindingsExportQuery(confirmed) mismatch: %+v", confirmedList)
	}
}

type sqlQueryTracer struct {
	mu      sync.Mutex
	queries []string
}

func (tr *sqlQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	tr.mu.Lock()
	tr.queries = append(tr.queries, data.SQL)
	tr.mu.Unlock()
	return ctx
}

func (tr *sqlQueryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (tr *sqlQueryTracer) reset() {
	tr.mu.Lock()
	tr.queries = nil
	tr.mu.Unlock()
}

func (tr *sqlQueryTracer) snapshot() []string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]string, len(tr.queries))
	copy(out, tr.queries)
	return out
}

func TestStageFindingsExportQueryCount(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()

	// Seed 1 finding with a real snapshot + 499 additional findings bound to the same snapshot.
	seedExchange(t, s, "qc-0", []byte("query count body"), false)
	first, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "qc-0", Role: "proof", Note: "seed"}})
	if err != nil {
		t.Fatal(err)
	}
	snapID := first.Traffic.Bindings[0].SnapshotID

	const totalFindings = 500
	allIDs := make([]int64, 0, totalFindings)
	allIDs = append(allIDs, first.FindingID)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < totalFindings; i++ {
		var fid int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO findings(task_id, vulnclass, name, severity, summary, evidence, worker, report, evidence_version, report_evidence_version)
VALUES($1, 'TEST', $2, 'low', 'summary', 'evidence', 'test', $3, 1, 1) RETURNING id`,
			in.TaskID, fmt.Sprintf("Finding %d", i), fmt.Sprintf("report-%d", i)).Scan(&fid); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_traffic_bindings(finding_id, snapshot_id, role, note, position)
VALUES($1, $2, 'proof', 'batch', 0)`, fid, snapID); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		allIDs = append(allIDs, fid)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Open a traced connection pool against the same Postgres DSN.
	cfg, err := pgx.ParseConfig(os.Getenv("ARTEX_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	tracer := &sqlQueryTracer{}
	cfg.Tracer = tracer
	tracedSQLDB := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { tracedSQLDB.Close() })

	tracedStore := New(&db.DB{DB: tracedSQLDB}, s.Traffic, s.Dir)

	// Empty slice must execute zero SQL statements.
	tracer.reset()
	if err := tracedStore.StageFindingsExport(ctx, nil, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	if qs := tracer.snapshot(); len(qs) != 0 {
		t.Fatalf("empty StageFindingsExport executed %d queries: %v", len(qs), qs)
	}

	for _, n := range []int{100, 500} {
		findings := make([]*db.DBFinding, n)
		for i := range n {
			findings[i] = &db.DBFinding{ID: allIDs[i]}
		}

		// Measure batched StageFindingsExport.
		tracer.reset()
		start := time.Now()
		if err := tracedStore.StageFindingsExport(ctx, findings, t.TempDir(), false); err != nil {
			t.Fatalf("StageFindingsExport(%d) failed: %v", n, err)
		}
		batchedDur := time.Since(start)
		batchedQueries := tracer.snapshot()

		var selectCount int
		var sawRepeatableReadOnly bool
		for _, q := range batchedQueries {
			lower := strings.ToLower(strings.TrimSpace(q))
			if strings.Contains(lower, "pg_advisory_xact_lock") {
				t.Fatalf("StageFindingsExport(%d) acquired advisory lock: %s", n, q)
			}
			if strings.HasPrefix(lower, "begin") && strings.Contains(lower, "repeatable read") && strings.Contains(lower, "read only") {
				sawRepeatableReadOnly = true
			}
			if strings.HasPrefix(lower, "select") {
				selectCount++
			}
		}
		if !sawRepeatableReadOnly {
			t.Fatalf("StageFindingsExport(%d) did not open a REPEATABLE READ READ ONLY transaction; queries=%v", n, batchedQueries)
		}
		if selectCount != 2 {
			t.Fatalf("StageFindingsExport(%d) executed %d SELECT queries, want exactly 2; queries=%v", n, selectCount, batchedQueries)
		}
		for i, f := range findings {
			if len(f.TrafficBindings) != 1 || f.TrafficCount != 1 {
				t.Fatalf("finding[%d] (id=%d) expected 1 binding, got %d", i, f.ID, len(f.TrafficBindings))
			}
		}

		// Measure legacy 3N loop for before-and-after comparison.
		tracer.reset()
		legacyStart := time.Now()
		if err := tracedStore.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
			for _, f := range findings {
				list, err := db.FindingTrafficTx(tx, f.ID)
				if err != nil {
					return err
				}
				var rep string
				if err := tx.QueryRow(`SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&rep); err != nil {
					return err
				}
				_ = list
			}
			return nil
		}); err != nil {
			t.Fatalf("legacy baseline(%d) failed: %v", n, err)
		}
		legacyDur := time.Since(legacyStart)
		legacySelects := 0
		for _, q := range tracer.snapshot() {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(q)), "select") {
				legacySelects++
			}
		}
		t.Logf("n=%d findings: batched=%d SELECTs (%v) vs legacy=%d SELECTs (%v)", n, selectCount, batchedDur, legacySelects, legacyDur)
	}

	// Verify StageFindingsExportQuery also executes exactly 2 SELECTs in a
	// REPEATABLE READ READ ONLY transaction without acquiring the advisory lock.
	tracer.reset()
	queried, err := tracedStore.StageFindingsExportQuery(ctx, db.FindingFilter{}, allIDs[:100], t.TempDir(), false)
	if err != nil {
		t.Fatalf("StageFindingsExportQuery(100) failed: %v", err)
	}
	if len(queried) != 100 {
		t.Fatalf("StageFindingsExportQuery(100) returned %d findings, want 100", len(queried))
	}
	var querySelects int
	var queryRepeatableReadOnly bool
	for _, q := range tracer.snapshot() {
		lower := strings.ToLower(strings.TrimSpace(q))
		if strings.Contains(lower, "pg_advisory_xact_lock") {
			t.Fatalf("StageFindingsExportQuery acquired advisory lock: %s", q)
		}
		if strings.HasPrefix(lower, "begin") && strings.Contains(lower, "repeatable read") && strings.Contains(lower, "read only") {
			queryRepeatableReadOnly = true
		}
		if strings.HasPrefix(lower, "select") {
			querySelects++
		}
	}
	if !queryRepeatableReadOnly || querySelects != 2 {
		t.Fatalf("StageFindingsExportQuery(100): repeatableReadOnly=%v selects=%d (want true, 2)", queryRepeatableReadOnly, querySelects)
	}
}
