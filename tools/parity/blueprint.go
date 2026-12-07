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

func readRemainingContracts(reader io.Reader) (map[string]bool, error) {
	features := make(map[string]bool)
	scanner := bufio.NewScanner(reader)
	inTable := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "| 기능 ID | 계약 또는 독립 관측 위치 |" {
			inTable = true
			continue
		}
		if !inTable || line == "|---|---|" {
			continue
		}
		if line == "" {
			break
		}
		if err := addRemainingContract(features, line); err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(features) == 0 {
		return nil, errors.New("empty §5.3 remaining contracts table")
	}
	return features, nil
}

// addRemainingContract records the feature IDs of one §5.3 table row. Each row
// names its contract location, and every feature ID appears once.
func addRemainingContract(features map[string]bool, line string) error {
	columns := strings.Split(line, "|")
	if len(columns) != 4 || strings.TrimSpace(columns[2]) == "" {
		return fmt.Errorf("invalid §5.3 remaining contract row: %s", line)
	}
	for _, id := range strings.Split(strings.TrimSpace(columns[1]), "·") {
		if !featureID.MatchString(id) || features[id] {
			return fmt.Errorf("invalid or duplicate §5.3 feature ID: %s", id)
		}
		features[id] = true
	}
	return nil
}
