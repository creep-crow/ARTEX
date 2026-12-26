package main

import (
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckFileDetectsLegacyHelpers(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{
			name: "default os import with all four helpers",
			src: "package sample\nimport \"os\"\nfunc f(err error) bool {\n" +
				"\treturn os." + "IsNotExist(err) || os." + "IsExist(err) || os." + "IsPermission(err) || os." + "IsTimeout(err)\n}\n",
			want: 4,
		},
		{
			name: "aliased os import",
			src: "package sample\nimport stdos \"os\"\nfunc f(err error) bool {\n" +
				"\treturn stdos." + "IsNotExist(err)\n}\n",
			want: 1,
		},
		{
			name: "dot os import",
			src: "package sample\nimport . \"os\"\nfunc f(err error) bool {\n" +
				"\treturn " + "IsNotExist(err)\n}\n",
			want: 1,
		},
		{
			name: "modern errors.Is is allowed",
			src: "package sample\nimport (\n\t\"errors\"\n\t\"os\"\n)\nfunc f(err error) bool {\n" +
				"\treturn errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrExist)\n}\n",
			want: 0,
		},
		{
			name: "comments and string literals are ignored",
			src: "package sample\nimport \"os\"\n" +
				"// os." + "IsNotExist(err) in comment\n" +
				"/* os." + "IsExist(err) in block comment */\n" +
				"const doc = \"os." + "IsPermission(err) and os." + "IsTimeout(err)\"\n" +
				"var _ = os.ErrNotExist\n",
			want: 0,
		},
		{
			name: "non-os package with same method name is ignored",
			src: "package sample\ntype custom struct{}\nfunc (custom) IsNotExist(error) bool { return false }\n" +
				"func f(err error) bool {\n\tvar c custom\n\treturn c.IsNotExist(err)\n}\n",
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			got, err := checkFile(fset, "sample.go", tc.src)
			if err != nil {
				t.Fatalf("checkFile returned error: %v", err)
			}
			if len(got) != tc.want {
				t.Fatalf("got %d violations (%+v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestCheckDirSkipsIgnoredDirs(t *testing.T) {
	dir := t.TempDir()
	ignored := filepath.Join(dir, "web")
	if err := os.MkdirAll(ignored, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	src := "package sample\nimport \"os\"\nfunc f(err error) bool { return os." + "IsNotExist(err) }\n"
	if err := os.WriteFile(filepath.Join(ignored, "ignored.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write ignored file: %v", err)
	}

	got, err := checkDir(dir)
	if err != nil {
		t.Fatalf("checkDir returned error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 violations from skipped dir, got %d", len(got))
	}
}
