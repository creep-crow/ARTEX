package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func openGovernanceTestDB(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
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
