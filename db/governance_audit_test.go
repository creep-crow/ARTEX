package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var governanceTestDBSeq atomic.Uint64

func parseGovernanceTestDSN(rawDSN string) (*url.URL, error) {
	u, err := url.Parse(rawDSN)
	if err != nil {
		return nil, errors.New("governance audit tests require a valid postgres:// or postgresql:// DSN: failed to parse URL")
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return nil, fmt.Errorf("governance audit tests require a postgres:// or postgresql:// DSN, got scheme %q", u.Scheme)
	}
	return u, nil
}

func openGovernanceTestDBForDSN(t *testing.T, baseDSN string) (*DB, string) {
	t.Helper()
	u, err := parseGovernanceTestDSN(baseDSN)
	if err != nil {
		t.Fatal(err)
	}

	adminURL := *u
	adminURL.Path = "/postgres"
	adminConn, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Fatalf("open postgres admin conn: %v", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Fatalf("ping postgres admin conn: %v", err)
	}

	tempDBName := fmt.Sprintf("artex_gov_audit_%d_%d", time.Now().UnixNano(), governanceTestDBSeq.Add(1))
	if _, err := adminConn.Exec(`CREATE DATABASE "` + tempDBName + `"`); err != nil {
		_ = adminConn.Close()
		t.Fatalf("create disposable test database %s: %v", tempDBName, err)
	}

	// Register cleanups in LIFO order:
	// 1. Test-local cleanups run while d is still open.
	// 2. d.Close() closes all connections to the disposable database.
	// 3. DROP DATABASE drops the disposable database.
	// 4. adminConn.Close() closes the admin connection.
	t.Cleanup(func() {
		if err := adminConn.Close(); err != nil {
			t.Errorf("close postgres admin conn: %v", err)
		}
	})
	t.Cleanup(func() {
		if _, err := adminConn.Exec(`DROP DATABASE IF EXISTS "` + tempDBName + `" WITH (FORCE)`); err != nil {
			t.Errorf("drop disposable test database %s: %v", tempDBName, err)
		}
	})

	tempURL := *u
	tempURL.Path = "/" + tempDBName
	d, err := Open(tempURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close disposable test database %s: %v", tempDBName, err)
		}
	})

	var curDB string
	if err := d.QueryRow(`SELECT current_database()`).Scan(&curDB); err != nil {
		t.Fatalf("query current_database(): %v", err)
	}
	if curDB != tempDBName {
		t.Fatalf("expected disposable database %q, got %q", tempDBName, curDB)
	}
	return d, tempDBName
}

// openGovernanceTestDB creates a disposable PostgreSQL database for governance
// audit tests so append-only audit rows written during tests never pollute the
// configured database.
func openGovernanceTestDB(t *testing.T) *DB {
	t.Helper()
	baseDSN, _, err := DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, _ := openGovernanceTestDBForDSN(t, baseDSN)
	return d
}

// governanceAuditDigest computes row count and a SHA-256 digest over
// governance_audit_events in a temporary synthetic database so assertions never
// log sensitive audit fields.
func governanceAuditDigest(t *testing.T, d *DB) (int, string) {
	t.Helper()
	rows, err := d.Query(`
		SELECT id, event_id, resource_type, resource_id, action, actor, actor_role,
		       decided_at, reason,
		       COALESCE(before_snapshot::text, ''),
		       COALESCE(after_snapshot::text, '')
		FROM governance_audit_events
		ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("query synthetic governance_audit_events: %v", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close synthetic governance_audit_events rows: %v", err)
		}
	}()

	h := sha256.New()
	count := 0
	for rows.Next() {
		var (
			id             int64
			eventID        string
			resourceType   string
			resourceID     string
			action         string
			actor          string
			actorRole      string
			decidedAt      time.Time
			reason         string
			beforeSnapshot string
			afterSnapshot  string
		)
		if err := rows.Scan(
			&id, &eventID, &resourceType, &resourceID, &action,
			&actor, &actorRole, &decidedAt, &reason,
			&beforeSnapshot, &afterSnapshot,
		); err != nil {
			t.Fatalf("scan synthetic governance_audit_events row %d: %v", count, err)
		}
		fmt.Fprintf(
			h,
			"%d|%s|%s|%s|%s|%s|%s|%d|%s|%s|%s\n",
			id, eventID, resourceType, resourceID, action,
			actor, actorRole, decidedAt.UTC().UnixNano(), reason,
			beforeSnapshot, afterSnapshot,
		)
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate synthetic governance_audit_events: %v", err)
	}
	return count, hex.EncodeToString(h.Sum(nil))
}

func TestParseGovernanceTestDSN(t *testing.T) {
	validCases := []struct {
		name   string
		dsn    string
		scheme string
	}{
		{
			name:   "postgres scheme",
			dsn:    "postgres://fake_user:fake_pass_999@127.0.0.1:5432/fake_db?sslmode=disable",
			scheme: "postgres",
		},
		{
			name:   "postgresql scheme",
			dsn:    "postgresql://fake_user:fake_pass_999@127.0.0.1:5432/fake_db?sslmode=disable",
			scheme: "postgresql",
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := parseGovernanceTestDSN(tc.dsn)
			if err != nil {
				t.Fatalf("expected valid DSN, got error: %v", err)
			}
			if u == nil {
				t.Fatalf("expected non-nil URL for valid DSN")
			}
			if u.Scheme != tc.scheme {
				t.Fatalf("unexpected parsed scheme: got %q want %q", u.Scheme, tc.scheme)
			}
		})
	}

	invalidCases := []struct {
		name            string
		dsn             string
		forbiddenTokens []string
		expectSubstr    string
	}{
		{
			name:            "missing scheme parse failure",
			dsn:             "://fake_user:fake_pass_999@127.0.0.1:5432/fake_db",
			forbiddenTokens: []string{"fake_user", "fake_pass_999", "fake_db"},
			expectSubstr:    "failed to parse URL",
		},
		{
			name:            "malformed escape in credentials",
			dsn:             "postgres://fake_user:fake_pass%zz@127.0.0.1:5432/fake_db",
			forbiddenTokens: []string{"fake_user", "fake_pass", "%zz", "fake_db"},
			expectSubstr:    "failed to parse URL",
		},
		{
			name:            "unsupported scheme",
			dsn:             "mysql://fake_user:fake_pass_999@127.0.0.1:3306/fake_db",
			forbiddenTokens: []string{"fake_user", "fake_pass_999", "fake_db"},
			expectSubstr:    `got scheme "mysql"`,
		},
		{
			name:            "empty scheme",
			dsn:             "/var/run/postgresql/fake_db",
			forbiddenTokens: []string{"fake_db"},
			expectSubstr:    `got scheme ""`,
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := parseGovernanceTestDSN(tc.dsn)
			if err == nil {
				t.Fatalf("expected error for invalid DSN case %q, got nil", tc.name)
			}
			if u != nil {
				t.Fatalf("expected nil URL on error for case %q", tc.name)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.expectSubstr) {
				t.Fatalf("error for case %q missing expected context %q", tc.name, tc.expectSubstr)
			}
			for _, tok := range tc.forbiddenTokens {
				if strings.Contains(msg, tok) {
					t.Fatalf("error for case %q leaked sensitive connection token", tc.name)
				}
			}
		})
	}
}

func TestOpenGovernanceTestDBIsolatesBaseDatabase(t *testing.T) {
	baseDSN, _, err := DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	u, err := parseGovernanceTestDSN(baseDSN)
	if err != nil {
		t.Fatal(err)
	}

	adminURL := *u
	adminURL.Path = "/postgres"
	adminConn, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Fatalf("open postgres admin conn: %v", err)
	}
	if err := adminConn.Ping(); err != nil {
		_ = adminConn.Close()
		t.Fatalf("ping postgres admin conn: %v", err)
	}
	t.Cleanup(func() {
		if err := adminConn.Close(); err != nil {
			t.Errorf("close postgres admin conn: %v", err)
		}
	})

	syntheticBaseDBName := fmt.Sprintf("artex_gov_base_%d_%d", time.Now().UnixNano(), governanceTestDBSeq.Add(1))
	if _, err := adminConn.Exec(`CREATE DATABASE "` + syntheticBaseDBName + `"`); err != nil {
		t.Fatalf("create synthetic base database %s: %v", syntheticBaseDBName, err)
	}
	t.Cleanup(func() {
		if _, err := adminConn.Exec(`DROP DATABASE IF EXISTS "` + syntheticBaseDBName + `" WITH (FORCE)`); err != nil {
			t.Errorf("drop synthetic base database %s: %v", syntheticBaseDBName, err)
		}
	})

	syntheticBaseURL := *u
	syntheticBaseURL.Path = "/" + syntheticBaseDBName
	syntheticBaseDB, err := Open(syntheticBaseURL.String())
	if err != nil {
		t.Fatalf("open synthetic base database %s: %v", syntheticBaseDBName, err)
	}
	t.Cleanup(func() {
		if err := syntheticBaseDB.Close(); err != nil {
			t.Errorf("close synthetic base database %s: %v", syntheticBaseDBName, err)
		}
	})

	ctx := context.Background()
	tag := fmt.Sprintf("iso-%d", time.Now().UnixNano())
	tx, err := syntheticBaseDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	seedEv, err := syntheticBaseDB.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		Actor:         "synthetic-auditor-" + tag,
		ActorRole:     "security_admin",
		Action:        "rule.created",
		ResourceType:  "intercept_rule",
		ResourceID:    "synthetic-" + tag,
		Reason:        "synthetic baseline record",
		AfterSnapshot: json.RawMessage(`{"synthetic":true}`),
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	beforeCount, beforeDigest := governanceAuditDigest(t, syntheticBaseDB)
	if beforeCount != 1 {
		t.Fatalf("expected 1 synthetic baseline audit row, got %d", beforeCount)
	}

	var disposableDBName string
	t.Run("disposable_writes", func(t *testing.T) {
		var disposableDB *DB
		disposableDB, disposableDBName = openGovernanceTestDBForDSN(t, syntheticBaseURL.String())
		if disposableDBName == syntheticBaseDBName {
			t.Fatalf("expected disposable database distinct from synthetic base %q", syntheticBaseDBName)
		}

		dtx, err := disposableDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		disposableEv, err := disposableDB.InsertGovernanceAuditEventTx(ctx, dtx, GovernanceAuditEvent{
			Actor:        "disposable-auditor-" + tag,
			ActorRole:    "admin",
			Action:       "rule.created",
			ResourceType: "intercept_rule",
			ResourceID:   "disposable-" + tag,
			Reason:       "disposable isolation write",
		})
		if err != nil {
			_ = dtx.Rollback()
			t.Fatal(err)
		}
		if err := dtx.Commit(); err != nil {
			t.Fatal(err)
		}

		if _, err := disposableDB.Exec(`UPDATE governance_audit_events SET reason = 'tampered' WHERE id = $1`, disposableEv.ID); err == nil {
			t.Fatal("expected UPDATE on disposable governance_audit_events to fail via append-only trigger")
		}
		if _, err := disposableDB.Exec(`DELETE FROM governance_audit_events WHERE id = $1`, disposableEv.ID); err == nil {
			t.Fatal("expected DELETE on disposable governance_audit_events to fail via append-only trigger")
		}
	})

	var disposableExists bool
	if err := adminConn.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, disposableDBName).Scan(&disposableExists); err != nil {
		t.Fatalf("check disposable database %q cleanup: %v", disposableDBName, err)
	}
	if disposableExists {
		t.Fatalf("expected disposable database %q to be dropped after subtest cleanup", disposableDBName)
	}

	afterCount, afterDigest := governanceAuditDigest(t, syntheticBaseDB)
	if afterCount != beforeCount || afterDigest != beforeDigest {
		t.Fatalf(
			"synthetic base database governance_audit_events changed: count before=%d after=%d digest_match=%v seed_event_id=%s",
			beforeCount, afterCount, beforeDigest == afterDigest, seedEv.EventID,
		)
	}
}

func TestGovernanceAuditTableIsAppendOnly(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()

	tag := fmt.Sprintf("append-only-%d", time.Now().UnixNano())
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := d.InsertGovernanceAuditEventTx(ctx, tx, GovernanceAuditEvent{
		Actor:        "auditor-" + tag,
		ActorRole:    "security_admin",
		Action:       "rule.created",
		ResourceType: "intercept_rule",
		ResourceID:   tag,
		Reason:       "immutability test",
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE governance_audit_events SET reason = 'tampered' WHERE id = $1`, ev.ID); err == nil {
		t.Fatal("expected UPDATE on governance_audit_events to fail via append-only trigger")
	}
	if _, err := d.Exec(`DELETE FROM governance_audit_events WHERE id = $1`, ev.ID); err == nil {
		t.Fatal("expected DELETE on governance_audit_events to fail via append-only trigger")
	}

	rows, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intercept_rule",
		ResourceID:   tag,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].Reason != "immutability test" {
		t.Fatalf("unexpected rows after blocked mutations: total=%d rows=%+v", total, rows)
	}
}

func TestGovernanceAuditFailClosedRollback(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("failclosed-%d", time.Now().UnixNano())
	audit := GovernanceAuditInput{
		Actor:     "alice-" + tag,
		ActorRole: "admin",
		Reason:    "rollback verification",
	}

	rule, err := d.CreateInterceptRuleAudited(
		ctx,
		"rule-"+tag, "tool_input", "string", "rm -rf /tmp/"+tag,
		"deny", "baseline", 10, true, false, 0, "deny",
		audit,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id = $1`, rule.ID)
	})

	boom := errors.New("simulated audit write failure")
	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error {
		return boom
	})
	t.Cleanup(func() { d.SetAuditWriteHook(nil) })

	// 1. Create must roll back.
	_, err = d.CreateInterceptRuleAudited(
		ctx,
		"rolled-back-"+tag, "tool_input", "string", "echo fail-"+tag,
		"deny", "should rollback", 10, true, false, 0, "deny",
		audit,
	)
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom error on create, got %v", err)
	}
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM intercept_rules WHERE name = $1`, "rolled-back-"+tag).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected rolled-back rule not to exist, count=%d", count)
	}

	// 2. Update must roll back.
	if _, err := d.UpdateInterceptRuleAudited(
		ctx, rule.ID,
		"mutated-"+tag, "tool_input", "string", rule.Pattern,
		"deny", "mutated", 10, true, false, 0, "deny",
		audit,
	); !errors.Is(err, boom) {
		t.Fatalf("expected boom error on update, got %v", err)
	}
	var persistedName string
	if err := d.QueryRow(`SELECT name FROM intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedName); err != nil {
		t.Fatal(err)
	}
	if persistedName != "rule-"+tag {
		t.Fatalf("expected rule name unchanged after failed update, got %q", persistedName)
	}

	// 3. Toggle must roll back.
	if _, err := d.ToggleInterceptRuleAudited(ctx, rule.ID, false, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom error on toggle, got %v", err)
	}
	var persistedEnabled bool
	if err := d.QueryRow(`SELECT enabled FROM intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedEnabled); err != nil {
		t.Fatal(err)
	}
	if !persistedEnabled {
		t.Fatal("expected rule to remain enabled after failed toggle")
	}

	// 4. Revoke must roll back.
	if _, err := d.RevokeInterceptRuleAudited(ctx, rule.ID, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom error on revoke, got %v", err)
	}
	var persistedStatus string
	var persistedRevokedAt *time.Time
	if err := d.QueryRow(`SELECT status, revoked_at FROM intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedStatus, &persistedRevokedAt); err != nil {
		t.Fatal(err)
	}
	if persistedStatus != RuleStatusActive || persistedRevokedAt != nil {
		t.Fatalf("expected rule to remain active after failed revoke, got status=%q revoked_at=%v", persistedStatus, persistedRevokedAt)
	}

	// 5. Settings update must roll back.
	settingKey := "test_rollback_setting_" + tag
	if err := d.SetSettingsAudited(ctx, map[string]string{settingKey: "secret-val"}, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom error on settings update, got %v", err)
	}
	val, ok, err := d.GetSetting(settingKey)
	if err != nil {
		t.Fatal(err)
	}
	if ok || val != "" {
		t.Fatalf("expected setting to remain unset after failed audit write, got ok=%v val=%q", ok, val)
	}
}

func TestBuiltinAssetRulesProtectedAndSoftRevoked(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("builtin-%d", time.Now().UnixNano())

	var builtinID int64
	err := d.QueryRow(`
		INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin, status)
		VALUES(TRUE, 'fuzzy_domain', $1, 'test builtin gov protection', TRUE, 'active')
		RETURNING id`,
		"*."+tag+".gov",
	).Scan(&builtinID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE id = $1`, builtinID)
	})

	// 1. Disabling builtin rule without reason must fail with ErrReasonRequired.
	_, err = d.ToggleAssetInterceptRuleAudited(ctx, builtinID, false, GovernanceAuditInput{
		Actor:     "admin-" + tag,
		ActorRole: "admin",
		Reason:    "   ",
	})
	if !errors.Is(err, ErrReasonRequired) {
		t.Fatalf("expected ErrReasonRequired when disabling builtin rule without reason, got %v", err)
	}

	// 2. Revoking builtin rule without reason must fail with ErrReasonRequired.
	_, err = d.RevokeAssetInterceptRuleAudited(ctx, builtinID, GovernanceAuditInput{
		Actor:     "admin-" + tag,
		ActorRole: "admin",
		Reason:    "",
	})
	if !errors.Is(err, ErrReasonRequired) {
		t.Fatalf("expected ErrReasonRequired when revoking builtin rule without reason, got %v", err)
	}

	// 3. Revoking builtin rule with explicit reason succeeds as soft-delete (row preserved, excluded from matching).
	revoked, err := d.RevokeAssetInterceptRuleAudited(ctx, builtinID, GovernanceAuditInput{
		Actor:     "sec.officer-" + tag,
		ActorRole: "security_admin",
		Reason:    "authorized temporary exception for test scope",
	})
	if err != nil {
		t.Fatalf("revoke builtin rule with reason failed: %v", err)
	}
	if revoked.Status != RuleStatusRevoked || revoked.Enabled || revoked.RevokedAt == nil || revoked.RevokedBy != "sec.officer-"+tag {
		t.Fatalf("unexpected revoked rule state: %+v", revoked)
	}

	// Verify row still exists in DB.
	var status, reason string
	if err := d.QueryRow(`SELECT status, revocation_reason FROM asset_intercept_rules WHERE id = $1`, builtinID).Scan(&status, &reason); err != nil {
		t.Fatalf("revoked builtin rule should still exist in DB: %v", err)
	}
	if status != RuleStatusRevoked || reason != "authorized temporary exception for test scope" {
		t.Fatalf("unexpected persisted revoked rule: status=%q reason=%q", status, reason)
	}

	// Verify revoked rule no longer matches targets.
	rules, err := d.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	if hit, _, ok := MatchAssetInterceptRules(rules, []string{"portal." + tag + ".gov"}, nil, nil); ok && hit.ID == builtinID {
		t.Fatalf("revoked rule %d should not match targets", builtinID)
	}

	// Verify re-revoking an already revoked rule fails with ErrRuleRevoked.
	if _, err := d.RevokeAssetInterceptRuleAudited(ctx, builtinID, GovernanceAuditInput{
		Actor:  "sec.officer-" + tag,
		Reason: "duplicate revoke",
	}); !errors.Is(err, ErrRuleRevoked) {
		t.Fatalf("expected ErrRuleRevoked on second revoke, got %v", err)
	}
}

func TestGovernanceAuditSecretRedaction(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("redact-%d", time.Now().UnixNano())
	audit := GovernanceAuditInput{
		Actor:     "admin-" + tag,
		ActorRole: "admin",
		Reason:    "secret redaction test",
	}

	// 1. Settings with secrets & proxy credentials.
	secretKey := "sk-brave-super-secret-" + tag
	secretProxy := "http://proxyuser:proxypass123@proxy.internal:8080"
	if err := d.SetSettingsAudited(ctx, map[string]string{
		"web_search_brave_key": secretKey,
		"global_proxy":         secretProxy,
	}, audit); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('web_search_brave_key', 'global_proxy') AND value IN ($1, $2)`, secretKey, secretProxy)
	})

	events, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "settings",
		Actor:        "admin-" + tag,
	})
	if err != nil || len(events) == 0 {
		t.Fatalf("expected settings audit event, len=%d err=%v", len(events), err)
	}
	afterStr := string(events[0].AfterSnapshot)
	if strings.Contains(afterStr, secretKey) || strings.Contains(afterStr, "proxypass123") {
		t.Fatalf("settings audit snapshot leaked secrets: %s", afterStr)
	}
	if !strings.Contains(afterStr, "[REDACTED]") {
		t.Fatalf("expected redacted placeholder in settings snapshot: %s", afterStr)
	}

	// 2. LLM profile with API key.
	apiKey := "sk-llm-super-secret-" + tag
	prof := LLMProfile{
		Name:    "Test Profile " + tag,
		Format:  "openai",
		APIKey:  apiKey,
		BaseURL: "https://api.example.invalid/v1",
		Model:   "gpt-4o-mini",
	}
	profID, err := d.SaveProfileAudited(ctx, &prof, audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id = $1`, profID)
	})

	profEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "llm_profile",
		ResourceID:   fmt.Sprintf("%d", profID),
	})
	if err != nil || len(profEvents) == 0 {
		t.Fatalf("expected llm_profile audit event, len=%d err=%v", len(profEvents), err)
	}
	if strings.Contains(string(profEvents[0].AfterSnapshot), apiKey) {
		t.Fatalf("llm_profile audit snapshot leaked API key: %s", string(profEvents[0].AfterSnapshot))
	}

	// 3. Notification channel with webhook token & password.
	webhookSecret := "whsec-top-secret-" + tag
	chCfg, _ := json.Marshal(map[string]any{
		"webhook_url": "https://hooks.example.invalid/services/secret",
		"secret":      webhookSecret,
		"password":    "smtp-password-" + tag,
	})
	enabledTrue := true
	ch := &NotificationChannel{
		Name:    "ch-" + tag,
		Kind:    "webhook",
		Mode:    "realtime",
		Enabled: &enabledTrue,
		Config:  chCfg,
	}
	chID, err := d.SaveNotificationChannelAudited(ctx, ch, []string{"secret", "password"}, audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_channels WHERE id = $1`, chID)
	})

	chEvents, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "notify_channel",
		ResourceID:   fmt.Sprintf("%d", chID),
	})
	if err != nil || len(chEvents) == 0 {
		t.Fatalf("expected notify_channel audit event, len=%d err=%v", len(chEvents), err)
	}
	chSnap := string(chEvents[0].AfterSnapshot)
	if strings.Contains(chSnap, webhookSecret) || strings.Contains(chSnap, "smtp-password-"+tag) {
		t.Fatalf("notify_channel audit snapshot leaked secrets: %s", chSnap)
	}
}

func TestSaveProfileAuditedNotFoundAndRollback(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("missing-prof-%d", time.Now().UnixNano())
	audit := GovernanceAuditInput{
		Actor:     "admin-" + tag,
		ActorRole: "admin",
		Reason:    "concurrent save after delete",
	}

	// 1. Updating a non-existent profile ID must return ErrLLMProfileNotFound and write no audit event.
	missingID := int64(987654321)
	if _, err := d.SaveProfileAudited(ctx, &LLMProfile{
		ID:      missingID,
		Name:    "Ghost " + tag,
		Format:  "openai",
		BaseURL: "https://api.example.invalid/v1",
		Model:   "gpt-4o-mini",
	}, audit); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("expected ErrLLMProfileNotFound, got %v", err)
	}
	events, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "llm_profile",
		ResourceID:   fmt.Sprintf("%d", missingID),
		Actor:        audit.Actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(events) != 0 {
		t.Fatalf("expected 0 audit events for missing profile update, got total=%d", total)
	}

	// 2. Existing profile update rolls back when audit write fails.
	createdID, err := d.SaveProfileAudited(ctx, &LLMProfile{
		Name:    "Original " + tag,
		Format:  "openai",
		BaseURL: "https://api.example.invalid/v1",
		Model:   "gpt-4o-mini",
	}, audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id = $1`, createdID)
	})

	boom := errors.New("simulated profile audit failure")
	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	t.Cleanup(func() { d.SetAuditWriteHook(nil) })

	if _, err := d.SaveProfileAudited(ctx, &LLMProfile{
		ID:      createdID,
		Name:    "Mutated " + tag,
		Format:  "openai",
		BaseURL: "https://api.example.invalid/v2",
		Model:   "gpt-4o-mini",
	}, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom on failed audit write, got %v", err)
	}
	prof, err := d.ProfileByID(createdID)
	if err != nil || prof == nil {
		t.Fatalf("expected original profile intact, prof=%+v err=%v", prof, err)
	}
	if prof.Name != "Original "+tag {
		t.Fatalf("expected profile update rolled back, got name=%q", prof.Name)
	}
}

func TestGovernanceAuditStrictURLAndArrayRedaction(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("strict-redact-%d", time.Now().UnixNano())
	audit := GovernanceAuditInput{
		Actor:     "admin-" + tag,
		ActorRole: "admin",
		Reason:    "strict url and array redaction test",
	}

	// 1. Direct unit checks on RedactURL / RedactProxyURL / RedactConfigMap.
	if got := RedactURL("https://fakeuser:fakepass@api.example.invalid:8443/v1/chat?api_key=fake-q-secret#frag"); got != "https://api.example.invalid:8443/v1/chat" {
		t.Fatalf("unexpected RedactURL output: %q", got)
	}
	if got := RedactURL("http://user:bad%zz@broken.example.invalid/v1?token=raw-leak"); got != RedactedValue {
		t.Fatalf("expected RedactedValue for malformed URL, got %q", got)
	}
	if got := RedactProxyURL("http://puser:ppass@proxy.example.invalid:8080/internal?token=proxy-secret#h"); got != "http://proxy.example.invalid:8080" {
		t.Fatalf("unexpected RedactProxyURL output: %q", got)
	}
	if got := RedactProxyURL("://not-a-valid-proxy-with-secret-val"); got != RedactedValue {
		t.Fatalf("expected RedactedValue for malformed proxy URL, got %q", got)
	}

	redactedCfg := RedactConfigMap(map[string]any{
		"targets": []any{
			map[string]any{
				"name":          "hook-a",
				"authorization": "Bearer fake-bearer-token-" + tag,
				"webhook_url":   "https://u:p@hooks.example.invalid/a?token=fake-hook-q-" + tag,
				"nested": []any{
					map[string]any{
						"api_key": "fake-nested-key-" + tag,
						"proxy":   "http://u2:p2@proxy2.example.invalid:3128?auth=fake-p2-" + tag,
					},
				},
			},
		},
	}, nil)
	rawCfg, err := json.Marshal(redactedCfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(rawCfg)
	for _, secret := range []string{"fake-bearer-token-" + tag, "fake-hook-q-" + tag, "fake-nested-key-" + tag, "fake-p2-" + tag, "u:p@", "u2:p2@"} {
		if strings.Contains(cfgStr, secret) {
			t.Fatalf("RedactConfigMap leaked %q in %s", secret, cfgStr)
		}
	}
	if !strings.Contains(cfgStr, "https://hooks.example.invalid/a") || !strings.Contains(cfgStr, "http://proxy2.example.invalid:3128") {
		t.Fatalf("expected non-sensitive URL fields retained in %s", cfgStr)
	}

	// 2. End-to-end before_snapshot and after_snapshot on LLM profile create + update.
	beforeBase := "https://beforeuser:beforepass@llm-before.example.invalid/v1?api_key=before-query-" + tag
	beforeProxy := "http://bpuser:bppass@proxy-before.example.invalid:8080/p?secret=before-proxy-q-" + tag
	afterBase := "http://afteruser:bad%zz@llm-after.example.invalid/v2?token=after-malformed-" + tag
	afterProxy := "http://apuser:appass@proxy-after.example.invalid:9090?auth=after-proxy-q-" + tag

	prof := LLMProfile{
		Name:    "RedactProfile " + tag,
		Format:  "openai",
		APIKey:  "sk-before-" + tag,
		BaseURL: beforeBase,
		Proxy:   beforeProxy,
		Model:   "gpt-4o-mini",
	}
	profID, err := d.SaveProfileAudited(ctx, &prof, audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id = $1`, profID)
	})

	prof.ID = profID
	prof.APIKey = "sk-after-" + tag
	prof.BaseURL = afterBase
	prof.Proxy = afterProxy
	if _, err := d.SaveProfileAudited(ctx, &prof, audit); err != nil {
		t.Fatal(err)
	}

	events, _, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "llm_profile",
		ResourceID:   fmt.Sprintf("%d", profID),
		Action:       "profile.updated",
	})
	if err != nil || len(events) != 1 {
		t.Fatalf("expected 1 profile.updated event, len=%d err=%v", len(events), err)
	}
	beforeStr := string(events[0].BeforeSnapshot)
	afterStr := string(events[0].AfterSnapshot)
	for _, secret := range []string{
		"beforeuser", "beforepass", "before-query-" + tag,
		"bpuser", "bppass", "before-proxy-q-" + tag,
		"sk-before-" + tag,
		"afteruser", "after-malformed-" + tag,
		"apuser", "appass", "after-proxy-q-" + tag,
		"sk-after-" + tag,
	} {
		if strings.Contains(beforeStr, secret) || strings.Contains(afterStr, secret) {
			t.Fatalf("profile update snapshots leaked %q: before=%s after=%s", secret, beforeStr, afterStr)
		}
	}
	var beforeMap, afterMap map[string]any
	if err := json.Unmarshal(events[0].BeforeSnapshot, &beforeMap); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(events[0].AfterSnapshot, &afterMap); err != nil {
		t.Fatal(err)
	}
	if beforeMap["base_url"] != "https://llm-before.example.invalid/v1" || beforeMap["proxy"] != "http://proxy-before.example.invalid:8080" {
		t.Fatalf("expected sanitized before URLs, got %s", beforeStr)
	}
	if afterMap["base_url"] != RedactedValue || afterMap["proxy"] != "http://proxy-after.example.invalid:9090" {
		t.Fatalf("expected malformed after base_url omitted as [REDACTED] and sanitized proxy, got %s", afterStr)
	}
}

func TestTaskInterceptRuleAuditedLifecycleAndRollback(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()
	tag := fmt.Sprintf("task-rule-%d", time.Now().UnixNano())
	audit := GovernanceAuditInput{
		Actor:     "  sec-" + tag + "  ",
		ActorRole: "  security_admin  ",
		Reason:    "  task rule governance test  ",
	}

	tk, err := d.CreateTask("task-"+tag, "target-"+tag, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(tk.ID); err != nil {
			t.Errorf("cleanup DeleteTask(%d): %v", tk.ID, err)
		}
	})

	store := d.Assets()

	// 1. Create succeeds and writes a rule.created audit event.
	rule, err := store.CreateTaskInterceptRuleAudited(ctx, tk.ID, "block", "exact_domain", tag+".example.invalid", "baseline", true, audit)
	if err != nil {
		t.Fatal(err)
	}
	resID := taskRuleResourceID(tk.ID, rule.ID)
	events, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "task_intercept_rule",
		ResourceID:   resID,
		Action:       "rule.created",
	})
	if err != nil || total != 1 || len(events) != 1 {
		t.Fatalf("expected 1 rule.created audit event, total=%d len=%d err=%v", total, len(events), err)
	}
	if events[0].Actor != "sec-"+tag || events[0].ActorRole != "security_admin" || events[0].Reason != "task rule governance test" {
		t.Fatalf("expected normalized audit fields, got %+v", events[0])
	}

	// 2. Missing rule ID or mismatched task ID returns ErrRuleNotFound.
	missingID := int64(987654321)
	if _, err := store.UpdateTaskInterceptRuleAudited(ctx, tk.ID, missingID, "allow", "exact_domain", "missing.invalid", "note", true, audit); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("expected ErrRuleNotFound on update, got %v", err)
	}
	if _, err := store.ToggleTaskInterceptRuleAudited(ctx, tk.ID, missingID, false, audit); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("expected ErrRuleNotFound on toggle, got %v", err)
	}
	if _, err := store.RevokeTaskInterceptRuleAudited(ctx, tk.ID, missingID, audit); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("expected ErrRuleNotFound on revoke, got %v", err)
	}
	if _, err := store.ToggleTaskInterceptRuleAudited(ctx, tk.ID+999999, rule.ID, false, audit); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("expected ErrRuleNotFound for mismatched task ID, got %v", err)
	}

	// 3. Fail-closed rollback when audit write fails for all four operations.
	boom := errors.New("simulated task rule audit failure")
	d.SetAuditWriteHook(func(_ *sql.Tx, _ GovernanceAuditEvent) error { return boom })
	t.Cleanup(func() { d.SetAuditWriteHook(nil) })

	if _, err := store.CreateTaskInterceptRuleAudited(ctx, tk.ID, "block", "exact_domain", "rollback-"+tag+".invalid", "should rollback", true, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom on task rule create, got %v", err)
	}
	var rolledBackCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM task_intercept_rules WHERE task_id = $1 AND pattern = $2`, tk.ID, "rollback-"+tag+".invalid").Scan(&rolledBackCount); err != nil {
		t.Fatal(err)
	}
	if rolledBackCount != 0 {
		t.Fatalf("expected rolled-back task rule not to exist, count=%d", rolledBackCount)
	}

	if _, err := store.UpdateTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, "allow", "exact_domain", "mutated-"+tag+".invalid", "mutated", false, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom on task rule update, got %v", err)
	}
	var persistedPattern string
	if err := d.QueryRow(`SELECT pattern FROM task_intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedPattern); err != nil {
		t.Fatal(err)
	}
	if persistedPattern != tag+".example.invalid" {
		t.Fatalf("expected pattern unchanged after failed update, got %q", persistedPattern)
	}

	if _, err := store.ToggleTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, false, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom on task rule toggle, got %v", err)
	}
	var persistedEnabled bool
	if err := d.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedEnabled); err != nil {
		t.Fatal(err)
	}
	if !persistedEnabled {
		t.Fatal("expected task rule to remain enabled after failed toggle")
	}

	if _, err := store.RevokeTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, audit); !errors.Is(err, boom) {
		t.Fatalf("expected boom on task rule revoke, got %v", err)
	}
	var persistedStatus string
	var persistedRevokedAt *time.Time
	if err := d.QueryRow(`SELECT status, revoked_at FROM task_intercept_rules WHERE id = $1`, rule.ID).Scan(&persistedStatus, &persistedRevokedAt); err != nil {
		t.Fatal(err)
	}
	if persistedStatus != RuleStatusActive || persistedRevokedAt != nil {
		t.Fatalf("expected task rule to remain active after failed revoke, got status=%q revoked_at=%v", persistedStatus, persistedRevokedAt)
	}

	// 4. Clear hook and verify update, toggle, revoke, and ErrRuleRevoked guards.
	d.SetAuditWriteHook(nil)

	updated, err := store.UpdateTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, "allow", "exact_domain", "updated-"+tag+".invalid", "updated note", true, audit)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Action != "allow" || updated.Pattern != "updated-"+tag+".invalid" {
		t.Fatalf("unexpected updated task rule: %+v", updated)
	}

	toggled, err := store.ToggleTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, false, audit)
	if err != nil {
		t.Fatal(err)
	}
	if toggled.Enabled {
		t.Fatalf("expected toggled task rule to be disabled: %+v", toggled)
	}

	revoked, err := store.RevokeTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, audit)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Status != RuleStatusRevoked || revoked.Enabled || revoked.RevokedAt == nil || revoked.RevokedBy != "sec-"+tag || revoked.RevocationReason != "task rule governance test" {
		t.Fatalf("unexpected revoked task rule: %+v", revoked)
	}

	if _, err := store.UpdateTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, "block", "exact_domain", "after-revoke.invalid", "note", true, audit); !errors.Is(err, ErrRuleRevoked) {
		t.Fatalf("expected ErrRuleRevoked on update after revoke, got %v", err)
	}
	if _, err := store.ToggleTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, true, audit); !errors.Is(err, ErrRuleRevoked) {
		t.Fatalf("expected ErrRuleRevoked on toggle after revoke, got %v", err)
	}
	if _, err := store.RevokeTaskInterceptRuleAudited(ctx, tk.ID, rule.ID, audit); !errors.Is(err, ErrRuleRevoked) {
		t.Fatalf("expected ErrRuleRevoked on second revoke, got %v", err)
	}

	// 5. Verify all four lifecycle audit events were persisted and append-only protection remains active.
	allEvents, allTotal, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "task_intercept_rule",
		ResourceID:   resID,
	})
	if err != nil || allTotal != 4 || len(allEvents) != 4 {
		t.Fatalf("expected 4 lifecycle audit events for %s, total=%d len=%d err=%v", resID, allTotal, len(allEvents), err)
	}
	if _, err := d.Exec(`UPDATE governance_audit_events SET reason = 'tampered' WHERE id = $1`, allEvents[0].ID); err == nil {
		t.Fatal("expected UPDATE on governance_audit_events to fail via append-only trigger")
	}
	if _, err := d.Exec(`DELETE FROM governance_audit_events WHERE id = $1`, allEvents[0].ID); err == nil {
		t.Fatal("expected DELETE on governance_audit_events to fail via append-only trigger")
	}
}

func TestGovernanceAuditRedactsInterceptRuleSnapshotsAndReason(t *testing.T) {
	d := openGovernanceTestDB(t)
	ctx := context.Background()

	auditCreate := GovernanceAuditInput{
		Actor:     "admin-synth@example.invalid",
		ActorRole: "admin",
		Reason:    "create SYNTH-RULE-7001 with Bearer PRIVATE_SAMPLE_TOKEN_0001",
	}
	patternWithSecret := `^curl\s+.*api_key=SYNTHETIC_PRIVATE_PLACEHOLDER$`
	msgWithSecret := "Blocked credential leak Bearer PRIVATE_SAMPLE_TOKEN_0001"
	rule, err := d.CreateInterceptRuleAudited(
		ctx, "SYNTH-RULE-7001", "tool_input", "regex", patternWithSecret,
		"ask", msgWithSecret, 50, true, false, 0, "deny", auditCreate,
	)
	if err != nil {
		t.Fatalf("CreateInterceptRuleAudited: %v", err)
	}
	// Live rule row must remain untouched for operational matching.
	if rule.Pattern != patternWithSecret || rule.Message != msgWithSecret {
		t.Fatalf("live rule unexpectedly modified: pattern=%q message=%q", rule.Pattern, rule.Message)
	}

	auditUpdate := GovernanceAuditInput{
		Actor:     "admin-synth@example.invalid",
		ActorRole: "admin",
		Reason:    "update rule password=SYNTHETIC_PRIVATE_PLACEHOLDER",
	}
	updated, err := d.UpdateInterceptRuleAudited(
		ctx, rule.ID, "SYNTH-RULE-7001", "tool_input", "regex", `^curl\s+.*Authorization:\s+Bearer PRIVATE_SAMPLE_TOKEN_0001$`,
		"deny", "Updated message api_key=SYNTHETIC_PRIVATE_PLACEHOLDER", 60, true, false, 0, "deny", auditUpdate,
	)
	if err != nil {
		t.Fatalf("UpdateInterceptRuleAudited: %v", err)
	}

	auditRevoke := GovernanceAuditInput{
		Actor:     "admin-synth@example.invalid",
		ActorRole: "admin",
		Reason:    "revoke SYNTH-RULE-7001 Bearer PRIVATE_SAMPLE_TOKEN_0001",
	}
	if _, err := d.RevokeInterceptRuleAudited(ctx, updated.ID, auditRevoke); err != nil {
		t.Fatalf("RevokeInterceptRuleAudited: %v", err)
	}

	events, total, err := d.ListGovernanceAuditEvents(ctx, 1, 10, GovernanceAuditFilter{
		ResourceType: "intercept_rule",
		ResourceID:   fmt.Sprintf("%d", rule.ID),
	})
	if err != nil {
		t.Fatalf("ListGovernanceAuditEvents: %v", err)
	}
	if total != 3 || len(events) != 3 {
		t.Fatalf("expected 3 audit events, got total=%d len=%d", total, len(events))
	}

	for _, ev := range events {
		if strings.Contains(ev.Reason, "PRIVATE_SAMPLE_TOKEN_0001") || strings.Contains(ev.Reason, "SYNTHETIC_PRIVATE_PLACEHOLDER") {
			t.Errorf("audit event %s leaked secret in reason: %q", ev.Action, ev.Reason)
		}
		if !strings.Contains(ev.Reason, RedactedValue) {
			t.Errorf("audit event %s expected %q in reason, got %q", ev.Action, RedactedValue, ev.Reason)
		}
		for label, snap := range map[string]json.RawMessage{"before": ev.BeforeSnapshot, "after": ev.AfterSnapshot} {
			if len(snap) == 0 {
				continue
			}
			if !json.Valid(snap) {
				t.Errorf("audit event %s %s snapshot is invalid JSON", ev.Action, label)
			}
			s := string(snap)
			if strings.Contains(s, "PRIVATE_SAMPLE_TOKEN_0001") || strings.Contains(s, "SYNTHETIC_PRIVATE_PLACEHOLDER") {
				t.Errorf("audit event %s %s snapshot leaked secret: %s", ev.Action, label, s)
			}
			if !strings.Contains(s, RedactedValue) {
				t.Errorf("audit event %s %s snapshot missing %q", ev.Action, label, RedactedValue)
			}
			// Non-secret regex syntax in pattern must be preserved.
			var parsed InterceptRule
			if err := json.Unmarshal(snap, &parsed); err != nil {
				t.Errorf("unmarshal %s %s snapshot: %v", ev.Action, label, err)
			}
			if !strings.HasPrefix(parsed.Pattern, `^curl\s+`) {
				t.Errorf("non-secret regex syntax lost in %s %s snapshot pattern: %q", ev.Action, label, parsed.Pattern)
			}
		}
	}
}
