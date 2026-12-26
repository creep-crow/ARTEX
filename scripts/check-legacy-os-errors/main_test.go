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

func TestCheckFileDistinguishesShadowedFromRealCalls(t *testing.T) {
	tests := []struct {
		name        string
		src         string
		wantHelpers []string
	}{
		{
			name: "default os import with shadowed params, locals, control flow, and real calls in same fixture",
			src: "package sample\n" +
				"import \"os\"\n" +
				"var Stdout = os.Stdout\n" +
				"type fake struct{}\n" +
				"func (fake) IsExist(error) bool { return false }\n" +
				"func shadowedParam(os fake, err error) bool { return os." + "IsExist(err) }\n" +
				"func (os fake) shadowedRecv(err error) bool { return os." + "IsExist(err) }\n" +
				"func shadowedResult(err error) (os fake) { _ = os." + "IsExist(err); return }\n" +
				"func shadowedLocalAndRealBefore(err error) bool {\n" +
				"\trealBefore := os." + "IsNotExist(err)\n" +
				"\tos := fake{}\n" +
				"\tshadowedAfter := os." + "IsExist(err)\n" +
				"\treturn realBefore || shadowedAfter\n" +
				"}\n" +
				"func shadowedVarRHS(err error) bool {\n" +
				"\tvar os = func(bool) fake { return fake{} }(os." + "IsPermission(err))\n" +
				"\treturn os." + "IsExist(err)\n" +
				"}\n" +
				"func shadowedControlFlow(err error) bool {\n" +
				"\tif os := (fake{}); os." + "IsExist(err) {\n" +
				"\t\treturn true\n" +
				"\t}\n" +
				"\tfor _, os := range ([]fake{{}}) {\n" +
				"\t\t_ = os." + "IsExist(err)\n" +
				"\t}\n" +
				"\tswitch os := any(fake{}).(type) {\n" +
				"\tcase fake:\n" +
				"\t\treturn os." + "IsExist(err)\n" +
				"\t}\n" +
				"\treturn false\n" +
				"}\n" +
				"func shadowedFuncLit(err error) bool {\n" +
				"\tfn := func(os fake) bool { return os." + "IsExist(err) }\n" +
				"\treturn fn(fake{})\n" +
				"}\n" +
				"func realCall(err error) bool { return os." + "IsTimeout(err) }\n",
			wantHelpers: []string{"os." + "IsNotExist", "os." + "IsPermission", "os." + "IsTimeout"},
		},
		{
			name: "aliased os import with shadowed and real calls in same fixture",
			src: "package sample\n" +
				"import stdos \"os\"\n" +
				"var Stdout = stdos.Stdout\n" +
				"type fake struct{}\n" +
				"func (fake) IsExist(error) bool { return false }\n" +
				"func shadowedParam(stdos fake, err error) bool { return stdos." + "IsExist(err) }\n" +
				"func shadowedLocal(err error) bool {\n" +
				"\tvar stdos fake\n" +
				"\treturn stdos." + "IsExist(err)\n" +
				"}\n" +
				"func realCall(err error) bool { return stdos." + "IsExist(err) }\n",
			wantHelpers: []string{"stdos." + "IsExist"},
		},
		{
			name: "dot os import with shadowed and real calls in same fixture",
			src: "package sample\n" +
				"import . \"os\"\n" +
				"var _ = Stdout\n" +
				"func shadowedParam(" + "IsExist func(error) bool, err error) bool { return " + "IsExist(err) }\n" +
				"func shadowedLocalAndRealBefore(err error) bool {\n" +
				"\trealBefore := " + "IsNotExist(err)\n" +
				"\t" + "IsNotExist := func(error) bool { return false }\n" +
				"\treturn realBefore || " + "IsNotExist(err)\n" +
				"}\n" +
				"func shadowedVar(err error) bool {\n" +
				"\tvar " + "IsPermission = func(error) bool { return false }\n" +
				"\treturn " + "IsPermission(err)\n" +
				"}\n" +
				"func realDotCall(err error) bool { return " + "IsExist(err) }\n",
			wantHelpers: []string{"IsNotExist", "IsExist"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			got, err := checkFile(fset, "sample.go", tc.src)
			if err != nil {
				t.Fatalf("checkFile returned error: %v", err)
			}
			if len(got) != len(tc.wantHelpers) {
				t.Fatalf("got %d violations (%+v), want %d (%v)", len(got), got, len(tc.wantHelpers), tc.wantHelpers)
			}
			for i, want := range tc.wantHelpers {
				if got[i].Helper != want {
					t.Errorf("violation[%d]: got helper %q at line %d, want %q", i, got[i].Helper, got[i].Pos.Line, want)
				}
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
