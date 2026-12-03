package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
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
	for _, dir := range []string{".", "../bootstrap"} {
		checkCatalogReferences(t, dir)
	}
}

func checkCatalogReferences(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".gen.go") {
			continue
		}
		file, err := parser.ParseFile(files, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			checkMessageKey(t, files, messageReference(node))
			return true
		})
	}
}

func checkMessageKey(t *testing.T, files *token.FileSet, expr ast.Expr) {
	t.Helper()
	literal, ok := expr.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return
	}
	key, _ := strconv.Unquote(literal.Value)
	if _, ok := messages[key]; key != "" && !ok {
		t.Errorf("%s: missing message key %q", files.Position(literal.Pos()), key)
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

func TestUnknownMessageKeyRemainsVisible(t *testing.T) {
	const key = "missing-example-key"
	if got := Text("en", key); got != key {
		t.Errorf("unknown message key = %q", got)
	}
}
