package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var operationRow = regexp.MustCompile("^\\| `(\\w+)` \\| `([A-Z]+ /[^`]+)` \\| `([^`]*)` \\| ([^|]+) \\| ([^|]+) \\| `([a-z]+)` \\| ([^|]+) \\|$")

func checkBlueprint(catalog Catalog, reader io.Reader) error {
	rows, err := readBlueprintRows(reader)
	if err != nil {
		return err
	}
	var problems []error
	for _, op := range catalog {
		row, found := rows[op.ID]
		if !found {
			problems = append(problems, fmt.Errorf("%s: absent from blueprint operation table", op.ID))
			continue
		}
		if expected := blueprintColumns(op); row != expected {
			problems = append(problems, fmt.Errorf("%s: blueprint mapping differs: %q != %q", op.ID, row, expected))
		}
		delete(rows, op.ID)
	}
	for id := range rows {
		problems = append(problems, fmt.Errorf("%s: blueprint operation absent from OpenAPI", id))
	}
	return errors.Join(problems...)
}

func readBlueprintRows(reader io.Reader) (map[string][6]string, error) {
	rows := make(map[string][6]string)
	lines := bufio.NewScanner(reader)
	for lines.Scan() {
		match := operationRow.FindStringSubmatch(lines.Text())
		if match == nil {
			continue
		}
		id := match[1]
		if _, duplicate := rows[id]; duplicate {
			return nil, fmt.Errorf("%s: duplicate blueprint operation", id)
		}
		var columns [6]string
		for i := range columns {
			columns[i] = strings.TrimSpace(match[i+2])
		}
		rows[id] = columns
	}
	return rows, lines.Err()
}

func blueprintColumns(op Operation) [6]string {
	mcp := op.MCP.Name
	if mcp == "" {
		mcp = "제외 · " + op.MCP.Reason
		if op.MCP.Exposure == "deferred" {
			mcp = "유예 · " + op.MCP.Reason
		}
	}
	return [6]string{
		op.Method + " " + strings.TrimPrefix(op.Path, "/api/v1"),
		orDash(op.CLI.Command),
		mcp,
		orDash(strings.Join(op.MCP.Toolset, " · ")),
		op.Risk,
		strings.Join(op.Features, "·"),
	}
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}
