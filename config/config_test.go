package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestAllowUnredactedExportsPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_ALLOW_UNREDACTED_EXPORTS", "")

	// Default when missing: fail-closed false.
	if AllowUnredactedExports() {
		t.Fatal("expected AllowUnredactedExports() == false by default")
	}

	// Config file true enables opt-out.
	_ = os.WriteFile(cfgPath, []byte(`{"allow_unredacted_exports":true}`), 0o644)
	if !AllowUnredactedExports() {
		t.Fatal("expected AllowUnredactedExports() == true from config file")
	}

	// Env false overrides config file true.
	t.Setenv("ARTEX_ALLOW_UNREDACTED_EXPORTS", "false")
	if AllowUnredactedExports() {
		t.Fatal("expected env false to override config true")
	}

	// Invalid env value fails closed to false.
	t.Setenv("ARTEX_ALLOW_UNREDACTED_EXPORTS", "not-a-bool")
	if AllowUnredactedExports() {
		t.Fatal("expected invalid env value to fail closed to false")
	}

	// Env true overrides config file false.
	_ = os.WriteFile(cfgPath, []byte(`{"allow_unredacted_exports":false}`), 0o644)
	t.Setenv("ARTEX_ALLOW_UNREDACTED_EXPORTS", "true")
	if !AllowUnredactedExports() {
		t.Fatal("expected env true to override config false")
	}
}

func TestAuditConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "missing.json"))
	t.Setenv("ARTEX_AUDIT_MAX_COMMAND_LEN", "")
	t.Setenv("ARTEX_AUDIT_REDACT_SECRETS", "")

	// Defaults when neither env nor file specifies values.
	if got := AuditMaxCommandLen(4096); got != 4096 {
		t.Fatalf("default max len: got %d want 4096", got)
	}
	if !AuditRedactSecrets() {
		t.Fatalf("default redact secrets should be true")
	}

	// Config file overrides defaults.
	os.WriteFile(cfgPath, []byte(`{"audit":{"max_command_len":1024,"redact_secrets":false}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got := AuditMaxCommandLen(4096); got != 1024 {
		t.Fatalf("file max len: got %d want 1024", got)
	}
	if AuditRedactSecrets() {
		t.Fatalf("file redact_secrets=false should apply")
	}

	// Env overrides config file.
	t.Setenv("ARTEX_AUDIT_MAX_COMMAND_LEN", "2048")
	t.Setenv("ARTEX_AUDIT_REDACT_SECRETS", "true")
	if got := AuditMaxCommandLen(4096); got != 2048 {
		t.Fatalf("env max len: got %d want 2048", got)
	}
	if !AuditRedactSecrets() {
		t.Fatalf("env redact_secrets=true should override file")
	}
}

func TestRedact(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		want      string
		forbidSub []string
	}{
		{
			name:      "valid_dsn_with_password",
			in:        "postgres://artex:supersecret@127.0.0.1:5432/artex?sslmode=disable",
			want:      "postgres://artex:****@127.0.0.1:5432/artex?sslmode=disable",
			forbidSub: []string{"supersecret"},
		},
		{
			name: "valid_dsn_without_password",
			in:   "postgres://artex@127.0.0.1:5432/artex?sslmode=disable",
			want: "postgres://artex@127.0.0.1:5432/artex?sslmode=disable",
		},
		{
			name:      "malformed_dsn_invalid_escape",
			in:        "postgres://artex:s3cr3t%zz@127.0.0.1:5432/artex?sslmode=disable",
			want:      "postgres://artex:****@127.0.0.1:5432/artex?sslmode=disable",
			forbidSub: []string{"s3cr3t%zz"},
		},
		{
			name:      "malformed_dsn_invalid_port_and_at_in_password",
			in:        "postgres://artex:p@ss:word@127.0.0.1:badport/artex",
			want:      "postgres://artex:****@127.0.0.1:badport/artex",
			forbidSub: []string{"p@ss:word"},
		},
		{
			name:      "malformed_dsn_userinfo_without_colon",
			in:        "postgres://rawtokenonly@127.0.0.1:badport/artex",
			want:      "postgres://****@127.0.0.1:badport/artex",
			forbidSub: []string{"rawtokenonly"},
		},
		{
			name:      "libpq_key_value_dsn",
			in:        "host=127.0.0.1 port=5432 user=artex password=kv_secret_123 dbname=artex",
			want:      "host=127.0.0.1 port=5432 user=artex password=**** dbname=artex",
			forbidSub: []string{"kv_secret_123"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if got != tc.want {
				t.Fatalf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
			}
			for _, f := range tc.forbidSub {
				if f != "" && strings.Contains(got, f) {
					t.Errorf("Redact(%q) leaked %q in %q", tc.in, f, got)
				}
			}
		})
	}
}
