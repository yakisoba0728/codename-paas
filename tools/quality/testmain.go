package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"strconv"
)

func inspectTestMain(positions *token.FileSet, file *ast.File) bool {
	osName := ""
	for _, spec := range file.Imports {
		if path, _ := strconv.Unquote(spec.Path.Value); path == "os" {
			osName = "os"
			if spec.Name != nil {
				osName = spec.Name.Name
			}
		}
	}

	valid := true
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "TestMain" {
			continue
		}
		if !runsTestMain(fn, osName) {
			_, _ = fmt.Fprintf(os.Stderr, "%s: TestMain은 마지막 문장에서 os.Exit(m.Run())으로 시험 상태를 전달해야 합니다.\n",
				positions.Position(fn.Pos()))
			valid = false
		}
	}
	return valid
}

func runsTestMain(fn *ast.FuncDecl, osName string) bool {
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) != 1 || fn.Body == nil || len(fn.Body.List) == 0 {
		return false
	}
	last, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ExprStmt)
	if !ok {
		return false
	}
	exit, ok := last.X.(*ast.CallExpr)
	if !ok || len(exit.Args) != 1 || !isSelector(exit.Fun, osName, "Exit") {
		return false
	}
	run, ok := exit.Args[0].(*ast.CallExpr)
	return ok && len(run.Args) == 0 && isSelector(run.Fun, params[0].Names[0].Name, "Run")
}

func isSelector(expr ast.Expr, receiver, method string) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != method {
		return false
	}
	name, ok := selector.X.(*ast.Ident)
	return ok && name.Name == receiver
}
