package db

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestNodeMetasProjection(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("meta projection test", "verify NodeMetas")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	gID, err := es.AddGoal(map[string]any{"text": "goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	iID, err := es.AddIntent(map[string]any{"summary": "intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fID, err := es.AddNode(KindFact, map[string]any{"summary": "fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	metas, err := es.NodeMetas(100)
	if err != nil {
		t.Fatalf("NodeMetas: %v", err)
	}
	nodes, err := es.Nodes(100)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if len(metas) != len(nodes) {
		t.Fatalf("NodeMetas len=%d want %d", len(metas), len(nodes))
	}
	byID := map[int64]NodeMeta{}
	for i, m := range metas {
		if m.ID != nodes[i].ID || m.Kind != nodes[i].Kind || m.State != nodes[i].State {
			t.Fatalf("mismatch at %d: meta=%+v node=(%d,%s,%s)", i, m, nodes[i].ID, nodes[i].Kind, nodes[i].State)
		}
		byID[m.ID] = m
	}
	if byID[gID].Kind != KindGoal || byID[iID].Kind != KindIntent || byID[fID].Kind != KindFact {
		t.Fatalf("unexpected meta kinds: %+v", byID)
	}

	limited, err := es.NodeMetas(2)
	if err != nil {
		t.Fatalf("NodeMetas(2): %v", err)
	}
	if len(limited) != 2 {
		t.Fatalf("NodeMetas(2) len=%d want 2", len(limited))
	}
}

func TestRecentFindingAndFactSummaries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("summary projection test", "verify finding/fact projections")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// Findings: one without summary, one with empty summary, two with text summaries.
	f1, err := es.AddNode(KindFinding, map[string]any{"vulnclass": "sqli"}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := es.AddNode(KindFinding, map[string]any{"summary": ""}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f3, err := es.AddNode(KindFinding, map[string]any{"summary": "XSS in /search"}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f4, err := es.AddNode(KindFinding, map[string]any{"summary": "IDOR in /profile"}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	fRows, err := es.RecentFindingSummaries(3)
	if err != nil {
		t.Fatalf("RecentFindingSummaries: %v", err)
	}
	if len(fRows) != 3 {
		t.Fatalf("len=%d want 3", len(fRows))
	}
	if fRows[0].ID != f4 || !fRows[0].HasSummary || fRows[0].Summary != "IDOR in /profile" {
		t.Fatalf("row 0 unexpected: %+v", fRows[0])
	}
	if fRows[1].ID != f3 || !fRows[1].HasSummary || fRows[1].Summary != "XSS in /search" {
		t.Fatalf("row 1 unexpected: %+v", fRows[1])
	}
	if fRows[2].ID != f2 || !fRows[2].HasSummary || fRows[2].Summary != "" {
		t.Fatalf("row 2 unexpected: %+v", fRows[2])
	}

	fAll, err := es.RecentFindingSummaries(10)
	if err != nil {
		t.Fatalf("RecentFindingSummaries(10): %v", err)
	}
	if len(fAll) != 4 || fAll[3].ID != f1 || fAll[3].HasSummary {
		t.Fatalf("expected missing summary to have HasSummary=false: %+v", fAll)
	}

	// Facts: test exclusion, newest-first order, summary nullability, and confidence type safety.
	fact1, err := es.AddNode(KindFact, map[string]any{"summary": "older fact", "confidence": "inferred"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fact2, err := es.AddNode(KindFact, map[string]any{"confidence": 123}, 0, "dismissed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fact3, err := es.AddNode(KindFact, map[string]any{"summary": "hidden newest fact", "confidence": "confirmed"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	facts, err := es.RecentFactSummaries(2, []int64{fact3})
	if err != nil {
		t.Fatalf("RecentFactSummaries: %v", err)
	}
	if len(facts) != 2 {
		t.Fatalf("len=%d want 2", len(facts))
	}
	if facts[0].ID != fact2 || facts[0].State != "dismissed" || facts[0].HasSummary || facts[0].Confidence != "" {
		t.Fatalf("fact row 0 unexpected: %+v", facts[0])
	}
	if facts[1].ID != fact1 || facts[1].State != "confirmed" || !facts[1].HasSummary || facts[1].Summary != "older fact" || facts[1].Confidence != "inferred" {
		t.Fatalf("fact row 1 unexpected: %+v", facts[1])
	}
}

func TestActiveDigestSummariesAndCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("digest summary test", "verify batched digest query")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	var factIDs []int64
	for i := 0; i < 5; i++ {
		id, err := es.AddNode(KindFact, map[string]any{"summary": "f"}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		factIDs = append(factIDs, id)
	}

	// dOld covers factIDs[0..1], dFresh covers factIDs[2..4], dEmpty covers none, dSuperseded will be retired.
	dOld, err := es.AddDigest(map[string]any{"body": "old digest"}, factIDs[:2])
	if err != nil {
		t.Fatal(err)
	}
	dFresh, err := es.AddDigest(map[string]any{"body": "fresh digest"}, factIDs[2:5])
	if err != nil {
		t.Fatal(err)
	}
	dEmpty, err := es.AddDigest(map[string]any{"body": "empty digest"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dSup, err := es.AddDigest(map[string]any{"body": "retired digest"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SupersedeDigests([]int64{dSup}); err != nil {
		t.Fatal(err)
	}

	cnt, err := es.CountActiveDigests()
	if err != nil {
		t.Fatalf("CountActiveDigests: %v", err)
	}
	if cnt != 3 {
		t.Fatalf("CountActiveDigests=%d want 3", cnt)
	}

	got, err := es.ActiveDigestSummaries()
	if err != nil {
		t.Fatalf("ActiveDigestSummaries: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len=%d want 3: %+v", len(got), got)
	}
	if got[0].ID != dFresh || got[0].Body != "fresh digest" || got[0].MemberCount != 3 || got[0].Freshness != factIDs[4] {
		t.Fatalf("got[0]=%+v want dFresh(%d, count=3, fresh=%d)", got[0], dFresh, factIDs[4])
	}
	if got[1].ID != dOld || got[1].Body != "old digest" || got[1].MemberCount != 2 || got[1].Freshness != factIDs[1] {
		t.Fatalf("got[1]=%+v want dOld(%d, count=2, fresh=%d)", got[1], dOld, factIDs[1])
	}
	if got[2].ID != dEmpty || got[2].Body != "empty digest" || got[2].MemberCount != 0 || got[2].Freshness != 0 {
		t.Fatalf("got[2]=%+v want dEmpty(%d, count=0, fresh=0)", got[2], dEmpty)
	}
}

func TestSummaryProjectionPreservesJSONTypes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("summary json type compat", "verify non-string summary values")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	samples := []struct {
		name       string
		payload    map[string]any
		want       any
		hasSummary bool
	}{
		{name: "number", payload: map[string]any{"summary": 42}, want: float64(42), hasSummary: true},
		{name: "boolean", payload: map[string]any{"summary": true}, want: true, hasSummary: true},
		{name: "object", payload: map[string]any{"summary": map[string]any{"k": "v", "n": 1}}, want: map[string]any{"k": "v", "n": float64(1)}, hasSummary: true},
		{name: "array", payload: map[string]any{"summary": []any{"a", 2}}, want: []any{"a", float64(2)}, hasSummary: true},
		{name: "null", payload: map[string]any{"summary": nil}, want: nil, hasSummary: false},
		{name: "missing", payload: map[string]any{"other": "x"}, want: nil, hasSummary: false},
		{name: "empty_string", payload: map[string]any{"summary": ""}, want: "", hasSummary: true},
		{name: "string", payload: map[string]any{"summary": "hello"}, want: "hello", hasSummary: true},
	}

	findingIDs := make([]int64, len(samples))
	factIDs := make([]int64, len(samples))
	for i, tc := range samples {
		fID, err := es.AddNode(KindFinding, tc.payload, 9, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add finding %s: %v", tc.name, err)
		}
		findingIDs[i] = fID

		factID, err := es.AddNode(KindFact, tc.payload, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add fact %s: %v", tc.name, err)
		}
		factIDs[i] = factID
	}

	// Legacy helper: unmarshal full node payload into map[string]any and read p["summary"].
	legacySummary := func(nodes []*Node) map[int64]any {
		out := make(map[int64]any, len(nodes))
		for _, n := range nodes {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			out[n.ID] = p["summary"]
		}
		return out
	}

	legacyFindings, err := es.ListByKind(KindFinding, 100)
	if err != nil {
		t.Fatalf("ListByKind(finding): %v", err)
	}
	wantFindingByID := legacySummary(legacyFindings)

	gotFindings, err := es.RecentFindingSummaries(20)
	if err != nil {
		t.Fatalf("RecentFindingSummaries: %v", err)
	}
	gotFindingByID := make(map[int64]FindingSummary, len(gotFindings))
	for _, r := range gotFindings {
		gotFindingByID[r.ID] = r
	}
	for i, tc := range samples {
		id := findingIDs[i]
		got, ok := gotFindingByID[id]
		if !ok {
			t.Fatalf("finding %s (id=%d) missing from RecentFindingSummaries", tc.name, id)
		}
		if !reflect.DeepEqual(got.Summary, tc.want) {
			t.Fatalf("finding %s: got Summary=%#v (%T), want %#v (%T)", tc.name, got.Summary, got.Summary, tc.want, tc.want)
		}
		if !reflect.DeepEqual(got.Summary, wantFindingByID[id]) {
			t.Fatalf("finding %s: projection=%#v (%T) != legacy=%#v (%T)", tc.name, got.Summary, got.Summary, wantFindingByID[id], wantFindingByID[id])
		}
		if got.HasSummary != tc.hasSummary {
			t.Fatalf("finding %s: HasSummary=%v want %v", tc.name, got.HasSummary, tc.hasSummary)
		}
	}

	legacyFacts, err := es.ListByKind(KindFact, 100)
	if err != nil {
		t.Fatalf("ListByKind(fact): %v", err)
	}
	wantFactByID := legacySummary(legacyFacts)

	gotFacts, err := es.RecentFactSummaries(20, nil)
	if err != nil {
		t.Fatalf("RecentFactSummaries: %v", err)
	}
	gotFactByID := make(map[int64]FactSummary, len(gotFacts))
	for _, r := range gotFacts {
		gotFactByID[r.ID] = r
	}
	for i, tc := range samples {
		id := factIDs[i]
		got, ok := gotFactByID[id]
		if !ok {
			t.Fatalf("fact %s (id=%d) missing from RecentFactSummaries", tc.name, id)
		}
		if !reflect.DeepEqual(got.Summary, tc.want) {
			t.Fatalf("fact %s: got Summary=%#v (%T), want %#v (%T)", tc.name, got.Summary, got.Summary, tc.want, tc.want)
		}
		if !reflect.DeepEqual(got.Summary, wantFactByID[id]) {
			t.Fatalf("fact %s: projection=%#v (%T) != legacy=%#v (%T)", tc.name, got.Summary, got.Summary, wantFactByID[id], wantFactByID[id])
		}
		if got.HasSummary != tc.hasSummary {
			t.Fatalf("fact %s: HasSummary=%v want %v", tc.name, got.HasSummary, tc.hasSummary)
		}
	}
}
