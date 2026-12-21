package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestAuditEndpointPersistencePaginationRestartAndDeleteCascadePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	reqJSON := func(handler http.Handler, token, method, path string, body any) (int, []byte) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	task, err := m.CreateTask("audit-persistence-test", "verify audit persistence", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	taskNumID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskNumID)
	})

	// 1. Trigger a command containing a secret via PreToolUse and attribution updates via PostToolUse.
	secretCmd, _ := json.Marshal(map[string]string{
		"command": "curl -H 'Authorization: Bearer top_secret_token_987654' https://example.test/",
	})
	if blocked, _, _ := task.Guard.Hooks().PreToolUse(context.Background(), "Bash", secretCmd); blocked {
		t.Fatal("expected benign command passthrough")
	}
	task.Guard.Hooks().PostToolUse(context.Background(), "Bash", secretCmd, []byte("200 OK"), false)
	task.Guard.Hooks().PostToolUse(context.Background(), "Bash", secretCmd, []byte("403 Forbidden WAF"), true)

	// 2. Seed 2,500 total audit entries (2,499 more) to verify pagination past the 2,000-entry RAM cap.
	const extra = 2499
	for i := 1; i <= extra; i++ {
		if _, err := m.pg.InsertGuardAudit(taskNumID, 1700000000+int64(i), "Bash", "allow", "", fmt.Sprintf("echo %d", i)); err != nil {
			t.Fatalf("InsertGuardAudit(%d): %v", i, err)
		}
	}

	type auditResp struct {
		Entries      []guard.AuditEntry `json:"entries"`
		Attributions map[string]int     `json:"attributions"`
		HasMore      bool               `json:"has_more"`
	}

	// Backward-compatible call with only ?task=<id> returns default page (200) and attributions.
	code, raw := reqJSON(h, tok, "GET", "/api/audit?task="+task.ID, nil)
	if code != 200 {
		t.Fatalf("GET /api/audit: %d %s", code, raw)
	}
	var firstResp auditResp
	if err := json.Unmarshal(raw, &firstResp); err != nil {
		t.Fatalf("unmarshal audit response: %v", err)
	}
	if len(firstResp.Entries) != defaultAuditPageLimit || !firstResp.HasMore {
		t.Fatalf("expected %d entries with has_more=true, got len=%d has_more=%v", defaultAuditPageLimit, len(firstResp.Entries), firstResp.HasMore)
	}
	if firstResp.Attributions["ok"] != 1 || firstResp.Attributions["blocked"] != 1 {
		t.Fatalf("unexpected attributions: %v", firstResp.Attributions)
	}

	// Paginate through all 2,500 entries using limit=500 and before_id.
	var all []guard.AuditEntry
	var beforeID int64
	for pages := 0; ; pages++ {
		path := fmt.Sprintf("/api/audit?task=%s&limit=500", task.ID)
		if beforeID > 0 {
			path += fmt.Sprintf("&before_id=%d", beforeID)
		}
		code, raw := reqJSON(h, tok, "GET", path, nil)
		if code != 200 {
			t.Fatalf("GET %s: %d %s", path, code, raw)
		}
		var page auditResp
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("unmarshal page: %v", err)
		}
		all = append(page.Entries, all...)
		if !page.HasMore {
			break
		}
		beforeID = page.Entries[0].ID
		if pages > 10 {
			t.Fatalf("pagination loop exceeded limit")
		}
	}
	if len(all) != 2500 {
		t.Fatalf("expected 2500 total entries across pages, got %d", len(all))
	}
	if strings.Contains(all[0].Command, "top_secret_token_987654") || !strings.Contains(all[0].Command, "Bearer [REDACTED]") {
		t.Fatalf("expected redacted command in first entry, got %q", all[0].Command)
	}

	// 3. Simulate server restart: new Manager + Server loading tasks from the same PostgreSQL DB.
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager after restart: %v", err)
	}
	defer m2.Close()
	td2 := t.TempDir()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	s2 := New(ctx2, m2, td2, td2, td2)
	h2 := s2.Handler()
	tok2, err := signJWT(s2.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt after restart: %v", err)
	}

	code, raw = reqJSON(h2, tok2, "GET", "/api/audit?task="+task.ID+"&limit=5", nil)
	if code != 200 {
		t.Fatalf("GET /api/audit after restart: %d %s", code, raw)
	}
	var afterRestart auditResp
	if err := json.Unmarshal(raw, &afterRestart); err != nil {
		t.Fatalf("unmarshal after restart: %v", err)
	}
	if len(afterRestart.Entries) != 5 || !afterRestart.HasMore {
		t.Fatalf("unexpected entries after restart: len=%d has_more=%v", len(afterRestart.Entries), afterRestart.HasMore)
	}
	if afterRestart.Entries[4].ID != all[len(all)-1].ID {
		t.Fatalf("latest entry ID mismatch after restart: got %d want %d", afterRestart.Entries[4].ID, all[len(all)-1].ID)
	}
	if afterRestart.Attributions["ok"] != 1 || afterRestart.Attributions["blocked"] != 1 {
		t.Fatalf("attributions did not survive restart: %v", afterRestart.Attributions)
	}

	// 4. Delete task via API and verify PostgreSQL cascade removes all audit & attribution rows.
	code, raw = reqJSON(h2, tok2, "DELETE", "/api/tasks/"+task.ID, map[string]bool{})
	if code != 200 {
		t.Fatalf("DELETE /api/tasks/%s: %d %s", task.ID, code, raw)
	}
	var auditCount, attribCount int
	if err := m2.pg.QueryRow(`SELECT COUNT(*) FROM guard_audit_entries WHERE task_id=$1`, taskNumID).Scan(&auditCount); err != nil {
		t.Fatalf("count guard_audit_entries: %v", err)
	}
	if err := m2.pg.QueryRow(`SELECT COUNT(*) FROM guard_attributions WHERE task_id=$1`, taskNumID).Scan(&attribCount); err != nil {
		t.Fatalf("count guard_attributions: %v", err)
	}
	if auditCount != 0 || attribCount != 0 {
		t.Fatalf("expected 0 rows after task delete, got audit=%d attrib=%d", auditCount, attribCount)
	}
}
