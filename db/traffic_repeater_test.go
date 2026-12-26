package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestRepeaterTabsAndHistoryPG(t *testing.T) {
	pg, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	ownerA := fmt.Sprintf("usr-repeater-a-%d", time.Now().UnixNano())
	ownerB := fmt.Sprintf("usr-repeater-b-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM traffic_repeater_tabs WHERE owner IN ($1, $2)`, ownerA, ownerB)
	})

	tab, err := pg.CreateRepeaterTab(RepeaterTabInput{
		Owner:      ownerA,
		Name:       "/api/v1/users/role",
		Method:     "POST",
		Scheme:     "https",
		Host:       "app.example.test",
		Port:       443,
		RawRequest: "POST /api/v1/users/role HTTP/1.1\r\nHost: app.example.test\r\n\r\n{\"role\":\"admin\"}",
	})
	if err != nil {
		t.Fatalf("CreateRepeaterTab: %v", err)
	}
	if tab.ID <= 0 || tab.Method != "POST" || tab.Scheme != "https" || tab.Port != 443 {
		t.Fatalf("unexpected tab: %+v", tab)
	}

	// Owner isolation: ownerB cannot list or fetch ownerA's tab.
	listB, err := pg.ListRepeaterTabs(ownerB)
	if err != nil {
		t.Fatalf("ListRepeaterTabs(ownerB): %v", err)
	}
	if len(listB) != 0 {
		t.Fatalf("expected 0 tabs for ownerB, got %d", len(listB))
	}
	gotB, err := pg.GetRepeaterTab(tab.ID, ownerB)
	if err != nil || gotB != nil {
		t.Fatalf("expected nil tab for ownerB, got %+v err=%v", gotB, err)
	}

	// Update tab name and settings.
	newName := "Role Escalation Check"
	follow := true
	updated, err := pg.UpdateRepeaterTab(tab.ID, ownerA, RepeaterTabPatch{
		Name:            &newName,
		FollowRedirects: &follow,
	})
	if err != nil {
		t.Fatalf("UpdateRepeaterTab: %v", err)
	}
	if updated.Name != newName || !updated.FollowRedirects {
		t.Fatalf("unexpected updated tab: %+v", updated)
	}

	// Duplicate tab.
	dup, err := pg.DuplicateRepeaterTab(tab.ID, ownerA)
	if err != nil {
		t.Fatalf("DuplicateRepeaterTab: %v", err)
	}
	if dup.ID == tab.ID || dup.RawRequest != tab.RawRequest {
		t.Fatalf("unexpected duplicated tab: %+v", dup)
	}

	// Append two history entries and verify newest-first order and parent summary update.
	ctx := context.Background()
	h1, err := pg.AppendRepeaterHistory(ctx, RepeaterHistoryInput{
		TabID:       tab.ID,
		Owner:       ownerA,
		Scheme:      "https",
		Host:        "app.example.test",
		Port:        443,
		Method:      "POST",
		URL:         "https://app.example.test/api/v1/users/role",
		RawRequest:  tab.RawRequest,
		RawResponse: "HTTP/1.1 403 Forbidden\r\n\r\ndenied",
		Status:      403,
		StatusText:  "403 Forbidden",
		LatencyMs:   95,
		ReqBytes:    int64(len(tab.RawRequest)),
		RespBytes:   32,
	})
	if err != nil {
		t.Fatalf("AppendRepeaterHistory #1: %v", err)
	}
	h2, err := pg.AppendRepeaterHistory(ctx, RepeaterHistoryInput{
		TabID:       tab.ID,
		Owner:       ownerA,
		Scheme:      "https",
		Host:        "app.example.test",
		Port:        443,
		Method:      "POST",
		URL:         "https://app.example.test/api/v1/users/role",
		RawRequest:  tab.RawRequest,
		RawResponse: "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}",
		Status:      200,
		StatusText:  "200 OK",
		LatencyMs:   142,
		ReqBytes:    int64(len(tab.RawRequest)),
		RespBytes:   30,
	})
	if err != nil {
		t.Fatalf("AppendRepeaterHistory #2: %v", err)
	}
	if h1.Seq != 1 || h2.Seq != 2 {
		t.Fatalf("expected seq 1,2 got %d,%d", h1.Seq, h2.Seq)
	}

	hist, err := pg.ListRepeaterHistory(tab.ID, ownerA, 50)
	if err != nil {
		t.Fatalf("ListRepeaterHistory: %v", err)
	}
	if len(hist) != 2 || hist[0].Seq != 2 || hist[1].Seq != 1 {
		t.Fatalf("expected newest-first history [2,1], got %+v", hist)
	}

	reloaded, err := pg.GetRepeaterTab(tab.ID, ownerA)
	if err != nil {
		t.Fatalf("GetRepeaterTab: %v", err)
	}
	if reloaded.LastStatus != 200 || reloaded.LastLatencyMs != 142 {
		t.Fatalf("expected last status 200 / 142ms, got %d / %dms", reloaded.LastStatus, reloaded.LastLatencyMs)
	}

	// Delete tab cascades history.
	ok, err := pg.DeleteRepeaterTab(tab.ID, ownerA)
	if err != nil || !ok {
		t.Fatalf("DeleteRepeaterTab: ok=%v err=%v", ok, err)
	}
	if entry, err := pg.GetRepeaterHistoryEntry(h2.ID, ownerA); err != nil || entry != nil {
		t.Fatalf("expected cascaded history deletion, got entry=%+v err=%v", entry, err)
	}
}
