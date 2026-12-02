package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

var (
	architectureRow     = regexp.MustCompile("^\\| (.*?) \\| A\\.9 \\| (.*?) → `(\\w+)` · `([A-Z]+ /[^`]+)` · (.*?) \\| (.*?) \\|.*$")
	surfaceCell         = regexp.MustCompile("^`([^`]+)`(?:(?: ↔ `([^`]+)`)|(?: · 제외 · (.+))|(?: · MCP 제외\\((.+)\\)))$")
	firstRelease        = regexp.MustCompile(`^(?:Alpha|GA)\(v0\.([0-9]+)\)`)
	architectureRisk    = regexp.MustCompile("^`?(read|safe|change|sensitive|destructive)`?(?:\\.| )")
	featureRow          = regexp.MustCompile(`^\| (F-[A-Z0-9]+-[0-9]+) \|`)
	featureID           = regexp.MustCompile(`^F-[A-Z0-9]+-[0-9]+$`)
	architectureToolset = regexp.MustCompile("toolset `([^`]+)`")
)

type architectureOperation struct {
	cli, tool, exclusion, route, risk, release string
	features, toolset                          []string
}

func readArchitectureRows(reader io.Reader) (map[string]architectureOperation, error) {
	rows := make(map[string]architectureOperation)
	scanner := bufio.NewScanner(reader)
	inTable := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#### A.9.1 ") {
			inTable = true
		} else if inTable && strings.HasPrefix(line, "#### ") {
			break
		}
		if !inTable || !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| CLI ↔") {
			continue
		}
		row := architectureRow.FindStringSubmatch(line)
		if row == nil {
			return nil, fmt.Errorf("unrecognized A.9.1 row: %s", line)
		}
		id := row[3]
		if _, duplicate := rows[id]; duplicate {
			return nil, fmt.Errorf("%s: duplicate A.9.1 operation", id)
		}
		operation, err := parseArchitectureRow(row)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		rows[id] = operation
	}
	return rows, scanner.Err()
}

func parseArchitectureRow(row []string) (architectureOperation, error) {
	surface := surfaceCell.FindStringSubmatch(row[1])
	if surface == nil || !strings.Contains(row[6], "Alpha") && !strings.Contains(row[6], "GA") {
		return architectureOperation{}, errors.New("missing surface or first release")
	}
	operation := architectureOperation{
		cli:  strings.TrimSuffix(strings.TrimPrefix(surface[1], "codename "), " <KEY> --from-stdin"),
		tool: surface[2], exclusion: surface[3] + surface[4],
		route: row[4], features: strings.Split(row[2], "·"), release: row[6],
	}
	if risk := architectureRisk.FindStringSubmatch(row[5]); risk != nil {
		operation.risk = risk[1]
	}
	if row[3] == "getOnboardingStatus" {
		operation.risk = "read"
	}
	if toolset := architectureToolset.FindStringSubmatch(row[5]); toolset != nil {
		operation.toolset = strings.Split(toolset[1], " + ")
	}
	return operation, nil
}

func checkArchitecture(catalog Catalog, architecture, prd io.Reader) error {
	rows, err := readArchitectureRows(architecture)
	if err != nil {
		return err
	}
	features, err := readFeatures(prd)
	if err != nil {
		return err
	}
	var problems []error
	for _, op := range catalog {
		row, found := rows[op.ID]
		if !found {
			problems = append(problems, fmt.Errorf("%s: absent from A.9.1", op.ID))
			continue
		}
		if !row.matches(op) {
			problems = append(problems, fmt.Errorf("%s: A.9.1 operation or surface differs", op.ID))
		}
		delete(rows, op.ID)
	}
	for id, row := range rows {
		if !row.laterRelease() {
			problems = append(problems, fmt.Errorf("%s: A.9.1 operation absent from OpenAPI", id))
		}
		problems = append(problems, checkFeatures(id, row.features, features)...)
	}
	for _, op := range catalog {
		problems = append(problems, checkFeatures(op.ID, op.Features, features)...)
	}
	return errors.Join(problems...)
}

func (row architectureOperation) laterRelease() bool {
	match := firstRelease.FindStringSubmatch(row.release)
	return match != nil && match[1] != "1" && match[1] != "0"
}

func (row architectureOperation) matches(op Operation) bool {
	if row.laterRelease() || op.Stability != "alpha" || row.route != op.Method+" "+strings.TrimPrefix(op.Path, "/api/v1") ||
		!sameMembers(row.features, op.Features) || row.risk != op.Risk || row.cli != orDash(op.CLI.Command) {
		return false
	}
	if row.tool != "" {
		return op.MCP.Exposure == "tool" && row.tool == op.MCP.Name &&
			(len(row.toolset) == 0 || sameMembers(row.toolset, op.MCP.Toolset))
	}
	return op.MCP.Exposure == "excluded" && (row.exclusion == op.MCP.Reason || equivalentReason(row.exclusion, op.MCP.Reason))
}

func sameMembers(left, right []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(left)), slices.Sorted(slices.Values(right)))
}

// These descriptions use different wording in A.9.1 and the frozen OpenAPI.
func equivalentReason(documented, published string) bool {
	approved := map[string]string{
		"사람 동작별 MFA":  "사람의 동작별 새 MFA",
		"관리 접속 상태 확인": "관리 접속과 사람 세션 확인",
		"설치 로컬 상태":    "설치 호스트 로컬 운영자 전용",
		"운영자 판단":      "사람의 복구 판단과 적용 확인",
	}
	return approved[documented] == published && published != ""
}

func readFeatures(reader io.Reader) (map[string]bool, error) {
	features := make(map[string]bool)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		if match := featureRow.FindStringSubmatch(line); match != nil {
			features[match[1]] = true
		} else if featureID.MatchString(line) {
			features[line] = true
		}
	}
	return features, scanner.Err()
}

func checkFeatures(id string, features []string, known map[string]bool) []error {
	var problems []error
	for _, feature := range features {
		if !known[feature] {
			problems = append(problems, fmt.Errorf("%s: %s absent from PRD", id, feature))
		}
	}
	return problems
}
