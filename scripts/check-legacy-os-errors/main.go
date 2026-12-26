package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var forbiddenHelpers = map[string]string{
	"IsNotExist":   "errors.Is(err, os.ErrNotExist)",
	"IsExist":      "errors.Is(err, os.ErrExist)",
	"IsPermission": "errors.Is(err, os.ErrPermission)",
	"IsTimeout":    "os.ErrDeadlineExceeded / net.Error",
}

type violation struct {
	Pos         token.Position
	Helper      string
	Replacement string
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"web":          true,
}

func checkDir(root string) ([]violation, error) {
	fset := token.NewFileSet()
	var violations []violation

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		fileViolations, err := checkFile(fset, path, nil)
		if err != nil {
			return err
		}
		violations = append(violations, fileViolations...)
		return nil
	})
	return violations, err
}

func checkFile(fset *token.FileSet, filename string, src any) ([]violation, error) {
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}

	osAliases := make(map[string]bool)
	dotImportOS := false
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || importPath != "os" {
			continue
		}
		if imp.Name == nil {
			osAliases["os"] = true
			continue
		}
		switch imp.Name.Name {
		case "_":
			// Blank import cannot be referenced.
		case ".":
			dotImportOS = true
		default:
			osAliases[imp.Name.Name] = true
		}
	}

	if len(osAliases) == 0 && !dotImportOS {
		return nil, nil
	}

	var violations []violation
	ast.Inspect(file, func(n ast.Node) bool {
		switch expr := n.(type) {
		case *ast.SelectorExpr:
			ident, ok := expr.X.(*ast.Ident)
			if !ok || !osAliases[ident.Name] {
				return true
			}
			if replacement, forbidden := forbiddenHelpers[expr.Sel.Name]; forbidden {
				violations = append(violations, violation{
					Pos:         fset.Position(expr.Pos()),
					Helper:      ident.Name + "." + expr.Sel.Name,
					Replacement: replacement,
				})
			}
		case *ast.CallExpr:
			if !dotImportOS {
				return true
			}
			ident, ok := expr.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			if replacement, forbidden := forbiddenHelpers[ident.Name]; forbidden {
				violations = append(violations, violation{
					Pos:         fset.Position(ident.Pos()),
					Helper:      ident.Name,
					Replacement: replacement,
				})
			}
		}
		return true
	})

	return violations, nil
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}

	violations, err := checkDir(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-legacy-os-errors: %v\n", err)
		os.Exit(1)
	}

	if len(violations) > 0 {
		fmt.Fprintln(os.Stderr, "Legacy os.Is* error checks are disallowed; use errors.Is instead:")
		for _, v := range violations {
			relPath := strings.TrimPrefix(v.Pos.Filename, "./")
			fmt.Fprintf(os.Stderr, "  %s:%d:%d: %s -> use %s\n", relPath, v.Pos.Line, v.Pos.Column, v.Helper, v.Replacement)
		}
		os.Exit(1)
	}
}
