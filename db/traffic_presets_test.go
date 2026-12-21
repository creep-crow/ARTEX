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
	presets, err := d.ListTrafficFilterPresets()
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
	if hideStaticPreset == nil || !hideStaticPreset.Builtin || !hideStaticPreset.Filters.HideStatic {
		t.Fatalf("missing/invalid hide_static builtin preset: %+v", hideStaticPreset)
	}
	if jsonAPIPreset == nil || !jsonAPIPreset.Builtin || !jsonAPIPreset.Filters.HideStatic || !slices.Equal(jsonAPIPreset.Filters.MimeTypes, []string{"json"}) {
		t.Fatalf("missing/invalid json_api builtin preset: %+v", jsonAPIPreset)
	}

	// Built-in presets cannot be deleted or modified directly.
	if _, err := d.DeleteTrafficFilterPreset(hideStaticPreset.ID); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("delete builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}
	rename := "renamed builtin"
	if _, err := d.PatchTrafficFilterPreset(hideStaticPreset.ID, TrafficFilterPresetPatch{Name: &rename}); !errors.Is(err, ErrTrafficFilterPresetBuiltin) {
		t.Fatalf("patch builtin err=%v, want ErrTrafficFilterPresetBuiltin", err)
	}

	// Custom preset create, duplicate name conflict, patch, and delete.
	name := fmt.Sprintf("API triage %d", time.Now().UnixNano())
	created, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{
		Name:        "  " + name + "  ",
		Description: "Focus on in-scope API calls",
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
	t.Cleanup(func() { _, _ = d.DeleteTrafficFilterPreset(created.ID) })

	if created.Builtin || created.Name != name {
		t.Fatalf("unexpected created preset: %+v", created)
	}
	if !slices.Equal(created.Filters.MimeTypes, []string{"json"}) {
		t.Fatalf("expected deduplicated mime_types, got %+v", created.Filters.MimeTypes)
	}

	if _, err := d.CreateTrafficFilterPreset(TrafficFilterPresetInput{Name: name}); !errors.Is(err, ErrTrafficFilterPresetNameConflict) {
		t.Fatalf("duplicate create err=%v, want ErrTrafficFilterPresetNameConflict", err)
	}

	newName := name + " v2"
	newFilters := created.Filters
	newFilters.ExcludePaths = []string{"/healthz"}
	updated, err := d.PatchTrafficFilterPreset(created.ID, TrafficFilterPresetPatch{
		Name:    &newName,
		Filters: &newFilters,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != newName || !slices.Equal(updated.Filters.ExcludePaths, []string{"/healthz"}) {
		t.Fatalf("unexpected updated preset: %+v", updated)
	}

	deleted, err := d.DeleteTrafficFilterPreset(created.ID)
	if err != nil || !deleted {
		t.Fatalf("delete custom preset=(%v, %v), want (true, nil)", deleted, err)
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
