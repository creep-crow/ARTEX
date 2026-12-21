package db

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestTrafficFilterPresetsLifecycleAndBuiltins(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Built-in presets are seeded idempotently on Open.
	presets, err := d.ListTrafficFilterPresets("ARTEX")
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
	if _, err := d.DeleteTrafficFilterPreset(hideStaticPreset.ID, "ARTEX"); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("delete builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}
	rename := "renamed builtin"
	if _, err := d.PatchTrafficFilterPreset(hideStaticPreset.ID, "ARTEX", TrafficFilterPresetPatch{Name: &rename}); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("patch builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}

	// Custom preset create, duplicate name conflict, patch, and delete.
	name := fmt.Sprintf("API triage %d", time.Now().UnixNano())
	created, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        "  " + name + "  ",
		Description: "Focus on in-scope API calls",
		Owner:       "ARTEX",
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
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(created.ID, "ARTEX") })

	if created.Builtin || created.Name != name || created.Owner != "ARTEX" || created.Visibility != TrafficPresetVisibilityPrivate {
		t.Fatalf("unexpected created preset: %+v", created)
	}
	if !slices.Equal(created.Filters.MimeTypes, []string{"json"}) {
		t.Fatalf("expected deduplicated mime_types, got %+v", created.Filters.MimeTypes)
	}

	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{Name: name, Owner: "ARTEX"}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("duplicate create err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	newName := name + " v2"
	newFilters := created.Filters
	newFilters.ExcludePaths = []string{"/healthz"}
	updated, err := d.PatchTrafficFilterPreset(created.ID, "ARTEX", TrafficFilterPresetPatch{
		Name:    &newName,
		Filters: &newFilters,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != newName || !slices.Equal(updated.Filters.ExcludePaths, []string{"/healthz"}) {
		t.Fatalf("unexpected updated preset: %+v", updated)
	}

	deleted, err := d.DeleteTrafficFilterPreset(created.ID, "ARTEX")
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

	const fakeSensitiveQuery = "FAKE_SENSITIVE_QUERY_ALICE_991"
	const fakeSensitiveBody = "FAKE_SENSITIVE_BODY_ALICE_882"

	name := fmt.Sprintf("Alice Private %d", time.Now().UnixNano())
	created, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        name,
		Description: "Private investigation with sensitive search terms",
		Owner:       "alice",
		Filters: TrafficFilterConfig{
			Query:      fakeSensitiveQuery,
			Body:       fakeSensitiveBody,
			HideStatic: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(created.ID, "alice") })

	if created.Visibility != TrafficPresetVisibilityPrivate || created.Owner != "alice" {
		t.Fatalf("expected private preset owned by alice, got %+v", created)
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
	aliceList, err := d.ListTrafficFilterPresets("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !containsID(aliceList, created.ID) {
		t.Fatalf("expected alice to see her private preset %d", created.ID)
	}
	bobList, err := d.ListTrafficFilterPresets("bob")
	if err != nil {
		t.Fatal(err)
	}
	if containsID(bobList, created.ID) {
		t.Fatalf("bob must not see alice's private preset %d", created.ID)
	}
	anonList, err := d.ListTrafficFilterPresets("")
	if err != nil {
		t.Fatal(err)
	}
	if containsID(anonList, created.ID) {
		t.Fatalf("empty owner must not see private preset %d", created.ID)
	}

	// Another user cannot modify or delete alice's private preset (fail-closed as not found).
	hijack := "hijacked"
	if _, err := d.PatchTrafficFilterPreset(created.ID, "bob", TrafficFilterPresetPatch{Name: &hijack}); !errors.Is(err, ErrTrafficFilterPresetNotFound) {
		t.Fatalf("bob patch private preset err=%v, want ErrTrafficFilterPresetNotFound", err)
	}
	if deleted, err := d.DeleteTrafficFilterPreset(created.ID, "bob"); err != nil || deleted {
		t.Fatalf("bob delete private preset=(%v, %v), want (false, nil)", deleted, err)
	}

	// Switching visibility to shared exposes the preset to bob, but bob still cannot mutate or delete it.
	shared := TrafficPresetVisibilityShared
	updated, err := d.PatchTrafficFilterPreset(created.ID, "alice", TrafficFilterPresetPatch{Visibility: &shared})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Visibility != TrafficPresetVisibilityShared {
		t.Fatalf("expected shared visibility, got %q", updated.Visibility)
	}
	bobList, err = d.ListTrafficFilterPresets("bob")
	if err != nil {
		t.Fatal(err)
	}
	if !containsID(bobList, created.ID) {
		t.Fatalf("expected bob to see explicitly shared preset %d", created.ID)
	}
	if _, err := d.PatchTrafficFilterPreset(created.ID, "bob", TrafficFilterPresetPatch{Name: &hijack}); !errors.Is(err, ErrTrafficFilterPresetForbidden) {
		t.Fatalf("bob patch shared preset err=%v, want ErrTrafficFilterPresetForbidden", err)
	}
	if _, err := d.DeleteTrafficFilterPreset(created.ID, "bob"); !errors.Is(err, ErrTrafficFilterPresetForbidden) {
		t.Fatalf("bob delete shared preset err=%v, want ErrTrafficFilterPresetForbidden", err)
	}

	// Owner deletion removes it for everyone.
	if deleted, err := d.DeleteTrafficFilterPreset(created.ID, "alice"); err != nil || !deleted {
		t.Fatalf("alice delete preset=(%v, %v), want (true, nil)", deleted, err)
	}
	aliceList, err = d.ListTrafficFilterPresets("alice")
	if err != nil {
		t.Fatal(err)
	}
	bobList, err = d.ListTrafficFilterPresets("bob")
	if err != nil {
		t.Fatal(err)
	}
	if containsID(aliceList, created.ID) || containsID(bobList, created.ID) {
		t.Fatalf("deleted preset %d must not remain listed", created.ID)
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
