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

type scope struct {
	parent   *scope
	shadowed map[string]bool
}

func newScope(parent *scope) *scope {
	return &scope{parent: parent}
}

func (s *scope) declare(ident *ast.Ident) {
	if ident == nil || ident.Name == "" || ident.Name == "_" {
		return
	}
	if s.shadowed == nil {
		s.shadowed = make(map[string]bool)
	}
	s.shadowed[ident.Name] = true
}

func (s *scope) isShadowed(name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.shadowed[name] {
			return true
		}
	}
	return false
}

func declareFieldList(s *scope, fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			s.declare(name)
		}
	}
}

type fileChecker struct {
	fset        *token.FileSet
	osAliases   map[string]bool
	dotImportOS bool
	violations  []violation
}

func (c *fileChecker) checkSelector(expr *ast.SelectorExpr, s *scope) {
	ident, ok := expr.X.(*ast.Ident)
	if !ok || !c.osAliases[ident.Name] || s.isShadowed(ident.Name) {
		return
	}
	if replacement, forbidden := forbiddenHelpers[expr.Sel.Name]; forbidden {
		c.violations = append(c.violations, violation{
			Pos:         c.fset.Position(expr.Pos()),
			Helper:      ident.Name + "." + expr.Sel.Name,
			Replacement: replacement,
		})
	}
}

func (c *fileChecker) checkCall(expr *ast.CallExpr, s *scope) {
	if !c.dotImportOS {
		return
	}
	ident, ok := expr.Fun.(*ast.Ident)
	if !ok || s.isShadowed(ident.Name) {
		return
	}
	if replacement, forbidden := forbiddenHelpers[ident.Name]; forbidden {
		c.violations = append(c.violations, violation{
			Pos:         c.fset.Position(ident.Pos()),
			Helper:      ident.Name,
			Replacement: replacement,
		})
	}
}

func (c *fileChecker) walk(node ast.Node, s *scope) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncDecl:
			c.walkFuncDecl(x, s)
			return false
		case *ast.FuncLit:
			c.walkFuncLit(x, s)
			return false
		case *ast.BlockStmt:
			c.walkBlock(x, s)
			return false
		case *ast.IfStmt:
			c.walkIfStmt(x, s)
			return false
		case *ast.ForStmt:
			c.walkForStmt(x, s)
			return false
		case *ast.RangeStmt:
			c.walkRangeStmt(x, s)
			return false
		case *ast.SwitchStmt:
			c.walkSwitchStmt(x, s)
			return false
		case *ast.TypeSwitchStmt:
			c.walkTypeSwitchStmt(x, s)
			return false
		case *ast.CaseClause:
			c.walkCaseClause(x, s)
			return false
		case *ast.CommClause:
			c.walkCommClause(x, s)
			return false
		case *ast.DeclStmt:
			c.walkDeclStmt(x, s)
			return false
		case *ast.AssignStmt:
			c.walkAssignStmt(x, s)
			return false
		case *ast.SelectorExpr:
			c.checkSelector(x, s)
			return true
		case *ast.CallExpr:
			c.checkCall(x, s)
			return true
		}
		return true
	})
}

func (c *fileChecker) walkFuncDecl(fn *ast.FuncDecl, parent *scope) {
	s := newScope(parent)
	if fn.Type.TypeParams != nil {
		declareFieldList(s, fn.Type.TypeParams)
	}
	if fn.Recv != nil {
		declareFieldList(s, fn.Recv)
	}
	if fn.Type.Params != nil {
		declareFieldList(s, fn.Type.Params)
	}
	if fn.Type.Results != nil {
		declareFieldList(s, fn.Type.Results)
	}
	if fn.Body != nil {
		c.walkBlock(fn.Body, s)
	}
}

func (c *fileChecker) walkFuncLit(fn *ast.FuncLit, parent *scope) {
	s := newScope(parent)
	if fn.Type.Params != nil {
		declareFieldList(s, fn.Type.Params)
	}
	if fn.Type.Results != nil {
		declareFieldList(s, fn.Type.Results)
	}
	if fn.Body != nil {
		c.walkBlock(fn.Body, s)
	}
}

func (c *fileChecker) walkBlock(b *ast.BlockStmt, parent *scope) {
	s := newScope(parent)
	for _, stmt := range b.List {
		c.walk(stmt, s)
	}
}

func (c *fileChecker) walkIfStmt(stmt *ast.IfStmt, parent *scope) {
	s := newScope(parent)
	c.walk(stmt.Init, s)
	c.walk(stmt.Cond, s)
	c.walk(stmt.Body, s)
	c.walk(stmt.Else, s)
}

func (c *fileChecker) walkForStmt(stmt *ast.ForStmt, parent *scope) {
	s := newScope(parent)
	c.walk(stmt.Init, s)
	c.walk(stmt.Cond, s)
	c.walk(stmt.Post, s)
	c.walk(stmt.Body, s)
}

func (c *fileChecker) walkRangeStmt(stmt *ast.RangeStmt, parent *scope) {
	c.walk(stmt.X, parent)
	s := newScope(parent)
	if stmt.Tok == token.DEFINE {
		if ident, ok := stmt.Key.(*ast.Ident); ok {
			s.declare(ident)
		}
		if ident, ok := stmt.Value.(*ast.Ident); ok {
			s.declare(ident)
		}
	} else {
		c.walk(stmt.Key, s)
		c.walk(stmt.Value, s)
	}
	c.walk(stmt.Body, s)
}

func (c *fileChecker) walkSwitchStmt(stmt *ast.SwitchStmt, parent *scope) {
	s := newScope(parent)
	c.walk(stmt.Init, s)
	c.walk(stmt.Tag, s)
	c.walk(stmt.Body, s)
}

func (c *fileChecker) walkTypeSwitchStmt(stmt *ast.TypeSwitchStmt, parent *scope) {
	s := newScope(parent)
	c.walk(stmt.Init, s)
	c.walk(stmt.Assign, s)
	c.walk(stmt.Body, s)
}

func (c *fileChecker) walkCaseClause(clause *ast.CaseClause, parent *scope) {
	for _, expr := range clause.List {
		c.walk(expr, parent)
	}
	s := newScope(parent)
	for _, stmt := range clause.Body {
		c.walk(stmt, s)
	}
}

func (c *fileChecker) walkCommClause(clause *ast.CommClause, parent *scope) {
	s := newScope(parent)
	c.walk(clause.Comm, s)
	for _, stmt := range clause.Body {
		c.walk(stmt, s)
	}
}

func (c *fileChecker) walkDeclStmt(stmt *ast.DeclStmt, s *scope) {
	gd, ok := stmt.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range gd.Specs {
		switch sp := spec.(type) {
		case *ast.ValueSpec:
			c.walk(sp.Type, s)
			for _, v := range sp.Values {
				c.walk(v, s)
			}
			for _, name := range sp.Names {
				s.declare(name)
			}
		case *ast.TypeSpec:
			s.declare(sp.Name)
			ts := s
			if sp.TypeParams != nil {
				ts = newScope(s)
				declareFieldList(ts, sp.TypeParams)
			}
			c.walk(sp.Type, ts)
		}
	}
}

func (c *fileChecker) walkAssignStmt(stmt *ast.AssignStmt, s *scope) {
	for _, rhs := range stmt.Rhs {
		c.walk(rhs, s)
	}
	if stmt.Tok == token.DEFINE {
		for _, lhs := range stmt.Lhs {
			if ident, ok := lhs.(*ast.Ident); ok {
				s.declare(ident)
			}
		}
		return
	}
	for _, lhs := range stmt.Lhs {
		c.walk(lhs, s)
	}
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

	checker := &fileChecker{
		fset:        fset,
		osAliases:   osAliases,
		dotImportOS: dotImportOS,
	}
	checker.walk(file, newScope(nil))
	return checker.violations, nil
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
