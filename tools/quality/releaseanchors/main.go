// Command releaseanchors checks the keyless blocks of the deployment examples with the agent's and the server's own
// decoding of agent-upgrade.json and upgrade.json (encoding/json into update.Config under "release"), for
// tools/quality/release-anchors.py.
//
// encoding/json keeps the last of duplicate keys, matches keys to fields case-insensitively with Unicode folding (the
// Kelvin sign is a K) and decodes escapes in keys, so reading the text cannot tell which identity the loader reads. A
// document that holds a key that folds to "keyless" anywhere is an upgrade configuration: it must have no duplicate
// keys and no keys that differ only in case, its keyless block must be release.keyless spelled exactly, every key
// under release must be a field the loader reads, spelled exactly, and the values the loader decodes must be the
// exact identity and issuer. A "keyless" key outside a document that decodes is refused, so a block the loader
// might read is never skipped.
//
// Input (standard input): {"identity": string, "issuer": string, "files": [{"name": string, "text": string}]}.
// Each file is a document as a whole and, for Markdown, each fenced code block. Every problem is printed as
// "name:line: problem"; the exit code is 1 when there is one and 2 when the input cannot be read.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/update"
)

type request struct {
	Identity string `json:"identity"`
	Issuer   string `json:"issuer"`
	Files    []struct {
		Name string `json:"name"`
		Text string `json:"text"`
	} `json:"files"`
}

// loaded is the part of agent-upgrade.json and upgrade.json that holds the release policy; both loaders decode
// update.Config under "release" (internal/agent/bootstrap/upgrade.go, internal/cp/local/upgrade/host.go).
type loaded struct {
	Release update.Config `json:"release"`
}

var (
	key      = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"\s*:`)
	testName = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:[a-z0-9-]+\.)+test(?:$|[^\w.-])`)
)

func main() {
	var in request
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil || in.Identity == "" || in.Issuer == "" {
		_, _ = fmt.Fprintln(os.Stderr, "입력 형식 오류", err)
		os.Exit(2)
	}
	failed := false
	for _, file := range in.Files {
		for _, problem := range check(file.Name, []byte(file.Text), in.Identity, in.Issuer) {
			_, _ = fmt.Println(problem)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// document is a candidate JSON document of a file: its byte range and first line.
type document struct {
	start, end, line int
}

func check(name string, text []byte, identity, issuer string) []string {
	var problems []string
	var decoded []document
	for _, doc := range documents(text) {
		tree, ok := parse(text[doc.start:doc.end])
		if !ok {
			continue
		}
		decoded = append(decoded, doc)
		for _, problem := range inspect(tree, text[doc.start:doc.end], identity, issuer) {
			problems = append(problems, fmt.Sprintf("%s:%d: keyless 설정의 %s", name, doc.line, problem))
		}
	}
	for _, match := range key.FindAllSubmatchIndex(text, -1) {
		var spelled string
		if json.Unmarshal(text[match[0]:match[3]+1], &spelled) != nil || !strings.EqualFold(spelled, "keyless") {
			continue
		}
		inside := slices.ContainsFunc(decoded, func(doc document) bool { return doc.start <= match[0] && match[1] <= doc.end })
		if !inside {
			line := bytes.Count(text[:match[0]], []byte("\n")) + 1
			problems = append(problems, fmt.Sprintf("%s:%d: keyless 키가 JSON으로 디코드되는 문서 밖에 있습니다", name, line))
		}
	}
	return problems
}

// documents are the whole text and every fenced code block (``` or ~~~).
func documents(text []byte) []document {
	found := []document{{0, len(text), 1}}
	offset, open, fence := 0, -1, ""
	for number, line := range strings.SplitAfter(string(text), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		switch {
		case open < 0 && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")):
			open, fence = offset+len(line), trimmed[:3]
			found = append(found, document{line: number + 2})
		case open >= 0 && strings.HasPrefix(trimmed, fence):
			found[len(found)-1].start, found[len(found)-1].end = open, offset
			open = -1
		}
		offset += len(line)
	}
	if open >= 0 {
		found = found[:len(found)-1]
	}
	return found
}

// node is a JSON value with every object key kept in order, duplicates included.
type node struct {
	keys   []string
	values []*node
	object bool
}

func parse(source []byte) (*node, bool) {
	decoder := json.NewDecoder(bytes.NewReader(source))
	decoder.UseNumber()
	tree, err := value(decoder)
	if err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return tree, true
}

func value(decoder *json.Decoder) (*node, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return &node{}, nil
	}
	result := &node{object: delim == '{'}
	for decoder.More() {
		if result.object {
			name, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			result.keys = append(result.keys, name.(string))
		}
		child, err := value(decoder)
		if err != nil {
			return nil, err
		}
		result.values = append(result.values, child)
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	return result, nil
}

func inspect(tree *node, source []byte, identity, issuer string) []string {
	paths, problems := keys(tree, nil)
	if len(paths) == 0 {
		return nil
	}
	if len(paths) != 1 || !slices.Equal(paths[0], []string{"release", "keyless"}) {
		problems = append(problems, fmt.Sprintf("keyless 키 위치가 정확히 release.keyless 하나가 아닙니다(%q)", paths))
	}
	for i, name := range tree.keys {
		if name == "release" {
			problems = append(problems, fields(tree.values[i], reflect.TypeFor[update.Config](), "release")...)
		} else if strings.EqualFold(name, "release") {
			problems = append(problems, fmt.Sprintf("대소문자 변형 키 %q가 있습니다", name))
		}
	}
	return append(problems, decoded(source, identity, issuer)...)
}

// keys returns the paths of every key that folds to "keyless" and the duplicate and case-variant keys of every object.
func keys(n *node, path []string) ([][]string, []string) {
	var paths [][]string
	var problems []string
	for i, name := range n.keys {
		for _, earlier := range n.keys[:i] {
			if earlier == name {
				problems = append(problems, fmt.Sprintf("중복 키 %q가 있습니다(제품 로더는 마지막 값을 읽음)", name))
			} else if strings.EqualFold(earlier, name) {
				problems = append(problems, fmt.Sprintf("대소문자만 다른 키 %q·%q가 있습니다", earlier, name))
			}
		}
		if strings.EqualFold(name, "keyless") {
			paths = append(paths, append(slices.Clone(path), name))
		}
	}
	for i, child := range n.values {
		next := path
		if n.object {
			next = append(slices.Clone(path), n.keys[i])
		}
		childPaths, childProblems := keys(child, next)
		paths, problems = append(paths, childPaths...), append(problems, childProblems...)
	}
	return paths, problems
}

// decoded compares the keyless policy the loaders decode with the exact identity and issuer.
func decoded(source []byte, identity, issuer string) []string {
	var config loaded
	if err := json.Unmarshal(source, &config); err != nil {
		return []string{fmt.Sprintf("제품 로더가 디코드하지 못합니다(%v)", err)}
	}
	var problems []string
	keyless := config.Release.Keyless
	if keyless.Issuer != issuer {
		problems = append(problems, fmt.Sprintf("issuer가 %s가 아닙니다(제품 로더가 읽는 값 %q)", issuer, keyless.Issuer))
	}
	if keyless.Identity != identity {
		problems = append(problems, fmt.Sprintf("identity가 D-058 신원 %s가 아닙니다(제품 로더가 읽는 값 %q)", identity, keyless.Identity))
	}
	for _, field := range []string{keyless.Executable, keyless.Identity, keyless.Issuer, keyless.TrustedRoot} {
		if testName.MatchString(field) {
			problems = append(problems, fmt.Sprintf(".test 이름이 있습니다(%q)", field))
		}
	}
	return problems
}

// fields requires every key of an object the loader decodes into a struct to be one of the fields it reads, spelled
// exactly as the field's JSON name.
func fields(n *node, kind reflect.Type, path string) []string {
	if !n.object {
		return nil
	}
	known := map[string]reflect.Type{}
	for field := range kind.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.IsExported() && name != "-" && name != "" {
			known[name] = field.Type
		}
	}
	var problems []string
	for i, name := range n.keys {
		field, ok := known[name]
		switch {
		case ok && field.Kind() == reflect.Struct:
			problems = append(problems, fields(n.values[i], field, path+"."+name)...)
		case ok:
		case slices.ContainsFunc(slices.Collect(maps.Keys(known)), func(known string) bool { return strings.EqualFold(known, name) }):
			problems = append(problems, fmt.Sprintf("%s의 대소문자 변형 키 %q가 있습니다", path, name))
		default:
			problems = append(problems, fmt.Sprintf("%s에 제품 로더가 읽지 않는 키 %q가 있습니다", path, name))
		}
	}
	return problems
}
