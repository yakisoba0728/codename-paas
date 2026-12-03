package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

func TestMessageCatalogCoverage(t *testing.T) {
	for key, entry := range messages {
		if strings.TrimSpace(entry.en) == "" || strings.TrimSpace(entry.ko) == "" {
			t.Errorf("incomplete translation for %q", key)
		}
	}
	files := token.NewFileSet()
	for _, dir := range []string{".", "../bootstrap"} {
		packages, err := parser.ParseDir(files, dir, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, pkg := range packages {
			for name, file := range pkg.Files {
				if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".gen.go") {
					continue
				}
				ast.Inspect(file, func(node ast.Node) bool {
					if expr := messageReference(node); expr != nil {
						if literal, ok := expr.(*ast.BasicLit); ok && literal.Kind == token.STRING {
							key, _ := strconv.Unquote(literal.Value)
							if _, ok := messages[key]; key != "" && !ok {
								t.Errorf("%s: missing message key %q", files.Position(literal.Pos()), key)
							}
						}
					}
					return true
				})
			}
		}
	}
}

func messageReference(node ast.Node) ast.Expr {
	switch value := node.(type) {
	case *ast.CallExpr:
		switch call := value.Fun.(type) {
		case *ast.Ident:
			if (call.Name == "issue" || call.Name == "Text") && len(value.Args) >= 2 {
				return value.Args[1]
			}
		case *ast.SelectorExpr:
			if (call.Sel.Name == "t" || call.Sel.Name == "text") && len(value.Args) == 1 {
				return value.Args[0]
			}
			if call.Sel.Name == "fail" && len(value.Args) == 2 {
				return value.Args[1]
			}
		}
	case *ast.KeyValueExpr:
		if key, ok := value.Key.(*ast.Ident); ok && key.Name == "text" {
			return value.Value
		}
	}
	return nil
}
