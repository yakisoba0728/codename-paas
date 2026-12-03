package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"regexp"
	"strings"
)

var todo = regexp.MustCompile(`\bTODO\b`)
var issue = regexp.MustCompile(`(?:#[1-9][0-9]*\b|\b[A-Z][A-Z0-9]+-[1-9][0-9]*\b|/issues/[1-9][0-9]*\b)`)

func main() {
	paths, err := io.ReadAll(os.Stdin)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	testMain := len(os.Args) == 2 && os.Args[1] == "--test-main"
	failed := false
	records := bytes.Split(paths, []byte{0})
	if len(records)%2 != 1 || len(records[len(records)-1]) != 0 {
		_, _ = fmt.Fprintln(os.Stderr, "소스 입력 형식 오류")
		os.Exit(1)
	}
	for i := 0; i < len(records)-1; i += 2 {
		if !inspect(string(records[i]), records[i+1], testMain) {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func inspect(path string, source []byte, testMain bool) bool {
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, path, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return false
	}
	if testMain {
		return inspectTestMain(positions, file)
	}
	if ast.IsGenerated(file) {
		return true
	}

	commentLines := make(map[int]struct{})
	failed := false
	for _, group := range file.Comments {
		license := isLicenseHeader(group, file.Package)
		for _, comment := range group.List {
			position := positions.PositionFor(comment.Pos(), false)
			if scanComment(position, comment.Text, license, commentLines) {
				failed = true
			}
			clear(source[position.Offset:commentEnd(source, position.Offset)])
		}
	}
	lines := bytes.Split(source, []byte{'\n'})
	code := 0
	for _, line := range lines {
		if len(bytes.Trim(line, "\x00 \t\r")) > 0 {
			code++
		}
	}
	if comments := len(commentLines); comments*5 > comments+code {
		_, _ = fmt.Fprintf(os.Stderr, "%s: 설명 주석 %d/%d행 (20%% 초과)\n", path, comments, comments+code)
	}
	return !failed
}

func isLicenseHeader(group *ast.CommentGroup, packagePosition token.Pos) bool {
	if group.End() > packagePosition {
		return false
	}
	header := strings.ToLower(strings.TrimSpace(group.Text()))
	return strings.HasPrefix(header, "copyright ") || strings.HasPrefix(header, "spdx-license-identifier:") ||
		strings.HasPrefix(header, "licensed under ")
}

func commentEnd(source []byte, start int) int {
	comment := source[start:]
	if bytes.HasPrefix(comment, []byte("/*")) {
		return start + 2 + bytes.Index(comment[2:], []byte("*/")) + 2
	}
	if newline := bytes.IndexByte(comment, '\n'); newline >= 0 {
		return start + newline
	}
	return len(source)
}

func scanComment(position token.Position, comment string, license bool, lines map[int]struct{}) bool {
	failed := false
	for offset, line := range strings.Split(comment, "\n") {
		number := position.Line + offset
		if todo.MatchString(line) && !issue.MatchString(line) {
			_, _ = fmt.Fprintf(os.Stderr, "%s:%d: TODO에 이슈 참조가 필요합니다.\n", position.Filename, number)
			failed = true
		}
		if !license && isExplanation(line) {
			lines[number] = struct{}{}
		}
	}
	return failed
}

func isExplanation(line string) bool {
	line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "/*"))
	lower := strings.ToLower(line)
	switch {
	case line == "", strings.HasPrefix(line, "go:"), strings.HasPrefix(line, "+build"),
		strings.HasPrefix(lower, "copyright"), strings.HasPrefix(lower, "spdx-"),
		strings.HasPrefix(lower, "licensed under"), strings.HasPrefix(lower, "nolint"),
		strings.HasPrefix(lower, "#nosec"):
		return false
	}
	return true
}
