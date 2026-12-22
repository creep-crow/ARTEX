package db

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

func createTestPresetUser(t *testing.T, d *DB, role string) *User {
	t.Helper()
	suffix := time.Now().UnixNano()
	hash, err := bcrypt.GenerateFromPassword([]byte("PresetPass!2026"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u, err := d.CreateUser(
		"",
		fmt.Sprintf("preset_%s_%d", role, suffix),
		fmt.Sprintf("preset_%s_%d@example.invalid", role, suffix),
		fmt.Sprintf("Preset %s", role),
		role,
		string(hash),
		true,
	)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", role, err)
	}
	if !strings.HasPrefix(u.ID, "usr-") {
		t.Fatalf("expected generated usr-* ID, got %q", u.ID)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM users WHERE id=$1`, u.ID)
	})
	return u
}

func TestTrafficFilterPresetsLifecycleAndBuiltins(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	owner := createTestPresetUser(t, d, RoleAdmin)

	// Built-in presets are seeded idempotently on Open.
	presets, err := d.ListTrafficFilterPresets(owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	var hideStaticPreset, jsonAPIPreset *TrafficFilterPreset
	for _, p := range presets {
		switch p.Key {
		case "hide_static":
			hideStaticPreset = p
		case "json_api":
			jsonAPIPreset = p
		}
	}
	if hideStaticPreset == nil || !hideStaticPreset.Builtin || hideStaticPreset.Visibility != TrafficPresetVisibilityShared || !hideStaticPreset.Filters.HideStatic {
		t.Fatalf("missing/invalid hide_static builtin preset: %+v", hideStaticPreset)
	}
	if jsonAPIPreset == nil || !jsonAPIPreset.Builtin || jsonAPIPreset.Visibility != TrafficPresetVisibilityShared || !jsonAPIPreset.Filters.HideStatic || !slices.Equal(jsonAPIPreset.Filters.MimeTypes, []string{"json"}) {
		t.Fatalf("missing/invalid json_api builtin preset: %+v", jsonAPIPreset)
	}

	// Built-in presets cannot be deleted or modified directly.
	if _, err := d.DeleteTrafficFilterPreset(hideStaticPreset.ID, owner.ID); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("delete builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}
	rename := "renamed builtin"
	if _, err := d.PatchTrafficFilterPreset(hideStaticPreset.ID, owner.ID, TrafficFilterPresetPatch{Name: &rename}); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("patch builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}

	// Custom presets (private or shared) cannot reuse a built-in preset name.
	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:       hideStaticPreset.Name,
		Owner:      owner.ID,
		Visibility: TrafficPresetVisibilityPrivate,
	}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("private create with builtin name err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}
	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:       jsonAPIPreset.Name,
		Owner:      owner.ID,
		Visibility: TrafficPresetVisibilityShared,
	}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("shared create with builtin name err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	// Custom preset create, duplicate name conflict, patch, and delete.
	name := fmt.Sprintf("API triage %d", time.Now().UnixNano())
	created, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        "  " + name + "  ",
		Description: "Focus on in-scope API calls",
		Owner:       owner.ID,
		Filters: TrafficFilterConfig{
			HideStatic:    true,
			InScope:       true,
			MimeTypes:     []string{"json", "JSON"},
			ExcludeHosts:  []string{"cdn.acme.com"},
			ExcludeStatus: []string{"304"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(created.ID, owner.ID) })

	if created.Builtin || created.Name != name || created.Owner != owner.ID || created.Visibility != TrafficPresetVisibilityPrivate {
		t.Fatalf("unexpected created preset: %+v", created)
	}
	if !slices.Equal(created.Filters.MimeTypes, []string{"json"}) {
		t.Fatalf("expected deduplicated mime_types, got %+v", created.Filters.MimeTypes)
	}

	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{Name: name, Owner: owner.ID}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("duplicate create err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	builtinName := hideStaticPreset.Name
	if _, err := d.PatchTrafficFilterPreset(created.ID, owner.ID, TrafficFilterPresetPatch{Name: &builtinName}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("rename to builtin name err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	newName := name + " v2"
	newFilters := created.Filters
	newFilters.ExcludePaths = []string{"/healthz"}
	updated, err := d.PatchTrafficFilterPreset(created.ID, owner.ID, TrafficFilterPresetPatch{
		Name:    &newName,
		Filters: &newFilters,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != newName || !slices.Equal(updated.Filters.ExcludePaths, []string{"/healthz"}) {
		t.Fatalf("unexpected updated preset: %+v", updated)
	}

	deleted, err := d.DeleteTrafficFilterPreset(created.ID, owner.ID)
	if err != nil || !deleted {
		t.Fatalf("delete custom preset=(%v, %v), want (true, nil)", deleted, err)
	}
}

func TestTrafficFilterPresetsOwnerAndVisibilityIsolation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	alice := createTestPresetUser(t, d, RoleOperator)
	bob := createTestPresetUser(t, d, RoleOperator)

	const fakeSensitiveQuery = "FAKE_SENSITIVE_QUERY_ALICE_991"
	const fakeSensitiveBody = "FAKE_SENSITIVE_BODY_ALICE_882"

	name := fmt.Sprintf("Operator Shared Name %d", time.Now().UnixNano())
	created, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        name,
		Description: "Private investigation with sensitive search terms",
		Owner:       alice.ID,
		Filters: TrafficFilterConfig{
			Query:      fakeSensitiveQuery,
			Body:       fakeSensitiveBody,
			HideStatic: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(created.ID, alice.ID) })

	if created.Visibility != TrafficPresetVisibilityPrivate || created.Owner != alice.ID {
		t.Fatalf("expected private preset owned by %s, got %+v", alice.ID, created)
	}

	// Bob can create a private preset with the exact same name as Alice's private preset.
	bobSameName, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        name,
		Description: "Bob's own private preset with same name",
		Owner:       bob.ID,
		Filters:     TrafficFilterConfig{HideStatic: true},
	})
	if err != nil {
		t.Fatalf("bob create same-named private preset failed: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(bobSameName.ID, bob.ID) })

	// Bob can also rename another private preset to match a private preset owned by Alice.
	aliceSecondName := fmt.Sprintf("Alice Rename Target %d", time.Now().UnixNano())
	aliceSecond, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  aliceSecondName,
		Owner: alice.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(aliceSecond.ID, alice.ID) })

	bobOther, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  fmt.Sprintf("Bob Temp %d", time.Now().UnixNano()),
		Owner: bob.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(bobOther.ID, bob.ID) })

	if _, err := d.PatchTrafficFilterPreset(bobOther.ID, bob.ID, TrafficFilterPresetPatch{Name: &aliceSecondName}); err != nil {
		t.Fatalf("bob rename private preset to match alice's private name failed: %v", err)
	}

	containsID := func(list []*TrafficFilterPreset, id int64) bool {
		for _, p := range list {
			if p.ID == id {
				return true
			}
		}
		return false
	}

	// Owner sees private preset; another user and empty owner do NOT.
	aliceList, err := d.ListTrafficFilterPresets(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !containsID(aliceList, created.ID) || containsID(aliceList, bobSameName.ID) {
		t.Fatalf("unexpected alice list visibility for presets %d / %d", created.ID, bobSameName.ID)
	}
	bobList, err := d.ListTrafficFilterPresets(bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(bobList, created.ID) || !containsID(bobList, bobSameName.ID) {
		t.Fatalf("unexpected bob list visibility for presets %d / %d", created.ID, bobSameName.ID)
	}
	anonList, err := d.ListTrafficFilterPresets("")
	if err != nil {
		t.Fatal(err)
	}
	if containsID(anonList, created.ID) || containsID(anonList, bobSameName.ID) {
		t.Fatalf("empty owner must not see private presets")
	}

	// Another user cannot modify or delete alice's private preset (fail-closed as not found).
	hijack := "hijacked"
	if _, err := d.PatchTrafficFilterPreset(created.ID, bob.ID, TrafficFilterPresetPatch{Name: &hijack}); !errors.Is(err, ErrTrafficFilterPresetNotFound) {
		t.Fatalf("bob patch private preset err=%v, want ErrTrafficFilterPresetNotFound", err)
	}
	if deleted, err := d.DeleteTrafficFilterPreset(created.ID, bob.ID); err != nil || deleted {
		t.Fatalf("bob delete private preset=(%v, %v), want (false, nil)", deleted, err)
	}

	// Switching Alice's preset to shared exposes it to Bob, blocks Bob from sharing
	// a preset with the same name, and still forbids Bob from mutating/deleting it.
	shared := TrafficPresetVisibilityShared
	updated, err := d.PatchTrafficFilterPreset(created.ID, alice.ID, TrafficFilterPresetPatch{Visibility: &shared})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Visibility != TrafficPresetVisibilityShared {
		t.Fatalf("expected shared visibility, got %q", updated.Visibility)
	}
	if _, err := d.PatchTrafficFilterPreset(bobSameName.ID, bob.ID, TrafficFilterPresetPatch{Visibility: &shared}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("bob promote conflicting shared preset err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}
	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:       name,
		Owner:      bob.ID,
		Visibility: TrafficPresetVisibilityShared,
	}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("bob create conflicting shared preset err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	bobList, err = d.ListTrafficFilterPresets(bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !containsID(bobList, created.ID) {
		t.Fatalf("expected bob to see explicitly shared preset %d", created.ID)
	}
	if _, err := d.PatchTrafficFilterPreset(created.ID, bob.ID, TrafficFilterPresetPatch{Name: &hijack}); !errors.Is(err, ErrTrafficFilterPresetForbidden) {
		t.Fatalf("bob patch shared preset err=%v, want ErrTrafficFilterPresetForbidden", err)
	}
	if _, err := d.DeleteTrafficFilterPreset(created.ID, bob.ID); !errors.Is(err, ErrTrafficFilterPresetForbidden) {
		t.Fatalf("bob delete shared preset err=%v, want ErrTrafficFilterPresetForbidden", err)
	}

	// Owner deletion removes it for everyone.
	if deleted, err := d.DeleteTrafficFilterPreset(created.ID, alice.ID); err != nil || !deleted {
		t.Fatalf("alice delete preset=(%v, %v), want (true, nil)", deleted, err)
	}
	aliceList, err = d.ListTrafficFilterPresets(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	bobList, err = d.ListTrafficFilterPresets(bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(aliceList, created.ID) || containsID(bobList, created.ID) {
		t.Fatalf("deleted preset %d must not remain listed", created.ID)
	}
}

func TestTrafficFilterPresetsLegacyMigrationExistingAccounts(t *testing.T) {
	d, baseDSN, schema := openIsolatedAuthTestDB(t)
	cleanAuthTables(t, d)

	admin := createTestPresetUser(t, d, RoleAdmin)
	operator := createTestPresetUser(t, d, RoleOperator)

	// Admin already has a private preset with a colliding name to verify safe disambiguation.
	collidingName := fmt.Sprintf("Legacy Collide %d", time.Now().UnixNano())
	existingAdminPreset, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  collidingName,
		Owner: admin.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(existingAdminPreset.ID, admin.ID) })

	// Insert legacy custom presets:
	// 1. owner='' (unique name)
	// 2. owner='ARTEX' colliding with BOTH existingAdminPreset and its first disambiguated candidate
	// 3. owner='ARTEX' at MaxTrafficPresetNameRunes colliding with BOTH original and first disambiguated candidate
	emptyOwnerName := fmt.Sprintf("Legacy Empty Owner %d", time.Now().UnixNano())
	var legacyEmptyID, legacyLiteralID, legacyLongID int64
	if err := d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, 'pre-upgrade empty owner', false, '', 'private', '{"hide_static":true}'::jsonb)
RETURNING id`, emptyOwnerName, trafficPresetNKey(emptyOwnerName)).Scan(&legacyEmptyID); err != nil {
		t.Fatal(err)
	}

	if err := d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, 'pre-upgrade literal ARTEX', false, 'ARTEX', 'private', '{"hide_static":true}'::jsonb)
RETURNING id`, collidingName, trafficPresetNKey(collidingName)).Scan(&legacyLiteralID); err != nil {
		t.Fatal(err)
	}

	firstCandidateName := disambiguatedLegacyPresetName(collidingName, legacyLiteralID, 1)
	existingCandidatePreset, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  firstCandidateName,
		Owner: admin.ID,
	})
	if err != nil {
		t.Fatalf("create pre-existing first candidate preset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(existingCandidatePreset.ID, admin.ID) })

	longCollidingName := strings.Repeat("长", MaxTrafficPresetNameRunes)
	existingLongPreset, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  longCollidingName,
		Owner: admin.ID,
	})
	if err != nil {
		t.Fatalf("create pre-existing max-length preset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(existingLongPreset.ID, admin.ID) })

	if err := d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, 'pre-upgrade max-length collision', false, 'ARTEX', 'private', '{"hide_static":true}'::jsonb)
RETURNING id`, longCollidingName, trafficPresetNKey(longCollidingName)).Scan(&legacyLongID); err != nil {
		t.Fatal(err)
	}

	longFirstCandidateName := disambiguatedLegacyPresetName(longCollidingName, legacyLongID, 1)
	existingLongCandidatePreset, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:  longFirstCandidateName,
		Owner: admin.ID,
	})
	if err != nil {
		t.Fatalf("create pre-existing max-length first candidate preset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(existingLongCandidatePreset.ID, admin.ID) })

	// Re-opening isolated DB triggers startup schema + seedBuiltins + legacy preset ownership migration.
	isolatedDSN, err := withSearchPath(baseDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Open(isolatedDSN)
	if err != nil {
		t.Fatalf("re-open DB for legacy preset migration: %v", err)
	}
	defer d2.Close()

	// All pre-existing admin presets and migrated legacy presets must be preserved.
	for _, id := range []int64{
		existingAdminPreset.ID,
		existingCandidatePreset.ID,
		existingLongPreset.ID,
		existingLongCandidatePreset.ID,
		legacyEmptyID,
		legacyLiteralID,
		legacyLongID,
	} {
		p, err := d2.GetTrafficFilterPreset(id)
		if err != nil || p == nil {
			t.Fatalf("GetTrafficFilterPreset(%d) = (%v, %v)", id, p, err)
		}
		if p.Owner != admin.ID || p.Visibility != TrafficPresetVisibilityPrivate {
			t.Fatalf("preset %d expected private owned by %s, got owner=%q visibility=%q", id, admin.ID, p.Owner, p.Visibility)
		}
		if gotRunes := utf8.RuneCountInString(p.Name); gotRunes == 0 || gotRunes > MaxTrafficPresetNameRunes {
			t.Fatalf("preset %d name %q rune count=%d out of bounds (1..%d)", id, p.Name, gotRunes, MaxTrafficPresetNameRunes)
		}
	}

	migratedLiteral, err := d2.GetTrafficFilterPreset(legacyLiteralID)
	if err != nil || migratedLiteral == nil {
		t.Fatalf("GetTrafficFilterPreset(%d): %v", legacyLiteralID, err)
	}
	wantLiteralName := disambiguatedLegacyPresetName(collidingName, legacyLiteralID, 2)
	if migratedLiteral.Name != wantLiteralName {
		t.Fatalf("legacyLiteralID name=%q, want %q", migratedLiteral.Name, wantLiteralName)
	}

	migratedLong, err := d2.GetTrafficFilterPreset(legacyLongID)
	if err != nil || migratedLong == nil {
		t.Fatalf("GetTrafficFilterPreset(%d): %v", legacyLongID, err)
	}
	wantLongName := disambiguatedLegacyPresetName(longCollidingName, legacyLongID, 2)
	if migratedLong.Name != wantLongName {
		t.Fatalf("legacyLongID name=%q, want %q", migratedLong.Name, wantLongName)
	}

	// Operator must NOT see the migrated private presets.
	opList, err := d2.ListTrafficFilterPresets(operator.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range opList {
		if p.ID == legacyEmptyID || p.ID == legacyLiteralID || p.ID == legacyLongID {
			t.Fatalf("operator %s must not see migrated private preset %d", operator.ID, p.ID)
		}
	}

	// Admin can list, rename, and delete the migrated presets.
	renamed := emptyOwnerName + " Claimed"
	if _, err := d2.PatchTrafficFilterPreset(legacyEmptyID, admin.ID, TrafficFilterPresetPatch{Name: &renamed}); err != nil {
		t.Fatalf("admin patch migrated preset: %v", err)
	}
	if deleted, err := d2.DeleteTrafficFilterPreset(legacyEmptyID, admin.ID); err != nil || !deleted {
		t.Fatalf("admin delete migrated preset=(%v, %v)", deleted, err)
	}
}

func TestTrafficFilterPresetsLegacyMigrationFirstAdmin(t *testing.T) {
	d, _, _ := openIsolatedAuthTestDB(t)
	cleanAuthTables(t, d)

	// Simulate legacy shared-password deployment before any user account exists.
	legacyHash, err := bcrypt.GenerateFromPassword([]byte("LegacySecret!2026"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(legacyAuthPassKey, string(legacyHash)); err != nil {
		t.Fatal(err)
	}

	legacyName := fmt.Sprintf("First Admin Legacy Preset %d", time.Now().UnixNano())
	var legacyID int64
	if err := d.QueryRow(`
INSERT INTO traffic_filter_presets(name, nkey, description, builtin, owner, visibility, filters)
VALUES ($1, $2, 'legacy single-password preset', false, 'ARTEX', 'private', '{"q":"FAKE_LEGACY_SECRET"}'::jsonb)
RETURNING id`, legacyName, trafficPresetNKey(legacyName)).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}

	// Startup migration with zero users must keep it fail-closed (owner='', private).
	if err := d.migrateLegacyTrafficFilterPresets(); err != nil {
		t.Fatalf("migrateLegacyTrafficFilterPresets(no users): %v", err)
	}
	unclaimed, err := d.GetTrafficFilterPreset(legacyID)
	if err != nil || unclaimed == nil {
		t.Fatalf("GetTrafficFilterPreset(%d): %v", legacyID, err)
	}
	if unclaimed.Owner != "" || unclaimed.Visibility != TrafficPresetVisibilityPrivate {
		t.Fatalf("expected unclaimed private preset before admin migration, got owner=%q vis=%q", unclaimed.Owner, unclaimed.Visibility)
	}
	if anonList, err := d.ListTrafficFilterPresets(""); err != nil {
		t.Fatal(err)
	} else {
		for _, p := range anonList {
			if p.ID == legacyID {
				t.Fatalf("unclaimed legacy preset %d must not be listed before migration", legacyID)
			}
		}
	}

	// First-time legacy admin migration generates a real usr-* ID and claims the preset.
	suffix := time.Now().UnixNano()
	migratedAdmin, err := d.MigrateLegacyAdmin(
		"",
		fmt.Sprintf("migrated_admin_%d", suffix),
		fmt.Sprintf("migrated_%d@example.invalid", suffix),
		"Migrated Admin",
		"LegacySecret!2026",
		"",
	)
	if err != nil {
		t.Fatalf("MigrateLegacyAdmin: %v", err)
	}
	if !strings.HasPrefix(migratedAdmin.ID, "usr-") {
		t.Fatalf("expected real generated usr-* ID, got %q", migratedAdmin.ID)
	}

	claimed, err := d.GetTrafficFilterPreset(legacyID)
	if err != nil || claimed == nil {
		t.Fatalf("GetTrafficFilterPreset after migrate: %v", err)
	}
	if claimed.Owner != migratedAdmin.ID || claimed.Visibility != TrafficPresetVisibilityPrivate {
		t.Fatalf("expected migrated admin %s to own private preset, got owner=%q vis=%q", migratedAdmin.ID, claimed.Owner, claimed.Visibility)
	}

	// A newly created operator must NOT see the migrated admin's private preset.
	operator := createTestPresetUser(t, d, RoleOperator)
	opList, err := d.ListTrafficFilterPresets(operator.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range opList {
		if p.ID == legacyID {
			t.Fatalf("operator %s must not see migrated admin's private preset %d", operator.ID, legacyID)
		}
	}

	// Migrated admin can list, update, and delete the claimed preset.
	adminList, err := d.ListTrafficFilterPresets(migratedAdmin.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range adminList {
		if p.ID == legacyID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected migrated admin %s to see claimed preset %d", migratedAdmin.ID, legacyID)
	}
	if deleted, err := d.DeleteTrafficFilterPreset(legacyID, migratedAdmin.ID); err != nil || !deleted {
		t.Fatalf("migrated admin delete claimed preset=(%v, %v)", deleted, err)
	}
}

func TestResolveTrafficScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("scope test", "verify traffic scope resolution", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	assets := d.Assets()
	if _, err := assets.AddAgentScope(task.ID, "root_domain", "acme.example.com", "target root", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "admin.other.example:8443", "admin panel", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "ip", "10.99.1.5", "single ip", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.99.2.0/24", "cidr block", "manual"); err != nil {
		t.Fatal(err)
	}

	rules, err := d.ResolveTrafficScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rules.Domains, "example.com") && !slices.Contains(rules.Domains, "acme.example.com") {
		t.Fatalf("expected root domain in rules.Domains, got %+v", rules.Domains)
	}
	if !slices.Contains(rules.Hosts, "admin.other.example") {
		t.Fatalf("expected admin.other.example in rules.Hosts, got %+v", rules.Hosts)
	}
	if !slices.Contains(rules.Hosts, "10.99.1.5") {
		t.Fatalf("expected 10.99.1.5 in rules.Hosts, got %+v", rules.Hosts)
	}
	if !slices.Contains(rules.CIDRs, "10.99.2.0/24") {
		t.Fatalf("expected 10.99.2.0/24 in rules.CIDRs, got %+v", rules.CIDRs)
	}
}
