// go-boundaries.py가 Go 구문에서 시스템 패키지의 참조와 별칭을 읽을 때 사용한다.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"strconv"
)

type use struct {
	File   string
	Symbol string
}

func main() {
	var paths []string
	if err := json.NewDecoder(os.Stdin).Decode(&paths); err != nil {
		exit(err)
	}
	uses := make([]use, 0)
	for _, filename := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
		if err != nil {
			exit(err)
		}
		imports := make(map[string]bool)
		for _, spec := range file.Imports {
			pkg, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				exit(err)
			}
			if pkg != "syscall" && pkg != "golang.org/x/sys/unix" {
				continue
			}
			name := path.Base(pkg)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name == "." || name == "_" {
				uses = append(uses, use{filename, name + " " + pkg})
				continue
			}
			imports[name] = true
		}
		if len(imports) == 0 {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := selector.X.(*ast.Ident)
			if ok && id.Obj == nil && imports[id.Name] {
				uses = append(uses, use{filename, selector.Sel.Name})
			}
			return true
		})
	}
	if err := json.NewEncoder(os.Stdout).Encode(uses); err != nil {
		exit(err)
	}
}

func exit(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
