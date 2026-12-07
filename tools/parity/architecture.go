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
	architectureRow = regexp.MustCompile("^\\| (.*?) \\| A\\.9 \\| (.*?) → `(\\w+)` · `([A-Z]+ /[^`]+)` · (.*?) \\| (.*?) \\|.*$")
	surfaceCell     = regexp.MustCompile("^`([^`]+)`(?:(?: ↔ `([^`]+)`)|(?: · 제외 · (.+))|(?: · MCP 제외\\((.+)\\)))$")

	architectureRisk    = regexp.MustCompile("^`?(read|safe|change|sensitive|destructive)`?(?:[.( ]|$)")
	featureID           = regexp.MustCompile(`^F-[A-Z0-9]+-[0-9]+$`)
	architectureToolset = regexp.MustCompile("toolset `([^`]+)`")
	releaseToken        = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	webToken            = regexp.MustCompile(`^웹 (v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(~v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))?|제외\([^()]+\))$`)
)

type architectureOperation struct {
	cli, tool, exclusion, route, risk, release string
	features, toolset                          []string
}

func readArchitectureRows(reader io.Reader) (map[string]architectureOperation, error) {
	rows := make(map[string]architectureOperation)
	scanner := bufio.NewScanner(reader)
	inSection, tableEnded := false, false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#### A.9.1 ") {
			inSection = true
		} else if inSection && strings.HasPrefix(line, "#### ") {
			break
		}
		if !inSection {
			continue
		}
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| CLI ↔") {
			tableEnded = tableEnded || len(rows) != 0
			continue
		}
		if tableEnded {
			return nil, fmt.Errorf("A.9.1 row outside the operation table: %s", line)
		}
		if err := addArchitectureRow(rows, line); err != nil {
			return nil, err
		}
	}
	return rows, scanner.Err()
}

// addArchitectureRow parses one A.9.1 operation table row into rows, refusing
// an unrecognized row or a duplicate operation ID.
func addArchitectureRow(rows map[string]architectureOperation, line string) error {
	row := architectureRow.FindStringSubmatch(line)
	if row == nil {
		return fmt.Errorf("unrecognized A.9.1 row: %s", line)
	}
	id := row[3]
	if _, duplicate := rows[id]; duplicate {
		return fmt.Errorf("%s: duplicate A.9.1 operation", id)
	}
	operation, err := parseArchitectureRow(row)
	if err != nil {
		return fmt.Errorf("%s: %w", id, err)
	}
	rows[id] = operation
	return nil
}

func parseArchitectureRow(row []string) (architectureOperation, error) {
	surface := surfaceCell.FindStringSubmatch(row[1])
	if surface == nil {
		return architectureOperation{}, errors.New("invalid CLI/MCP surface")
	}
	release, web, found := strings.Cut(row[6], " · ")
	if !found || !releaseToken.MatchString(release) || !webToken.MatchString(web) {
		return architectureOperation{}, fmt.Errorf("invalid A.9.1 first release or web token %q", row[6])
	}
	operation := architectureOperation{
		cli:  strings.TrimSuffix(strings.TrimPrefix(surface[1], "codename "), " <KEY> --from-stdin"),
		tool: surface[2], exclusion: surface[3] + surface[4],
		route: row[4], features: strings.Split(row[2], "·"), release: release,
	}
	if risk := architectureRisk.FindStringSubmatch(row[5]); risk != nil {
		operation.risk = risk[1]
	}
	if toolset := architectureToolset.FindStringSubmatch(row[5]); toolset != nil {
		operation.toolset = strings.Split(toolset[1], " + ")
	}
	return operation, nil
}

func checkArchitecture(catalog Catalog, architecture, prd, remaining io.Reader) error {
	rows, err := readArchitectureRows(architecture)
	if err != nil {
		return err
	}
	features, err := readFeatures(prd)
	if err != nil {
		return err
	}
	covered, err := readRemainingContracts(remaining)
	if err != nil {
		return err
	}
	var problems []error
	for _, op := range catalog {
		for _, id := range op.Features {
			covered[id] = true
		}
		problems = append(problems, checkFeatures(op.ID, op.Features, features)...)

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
		if row.release == "v0.1" {
			problems = append(problems, fmt.Errorf("%s: A.9.1 operation absent from OpenAPI", id))
		}
		problems = append(problems, checkFeatures(id, row.features, features)...)
	}
	problems = append(problems, checkFeatureCoverage(features, covered)...)
	return errors.Join(problems...)
}

func checkFeatureCoverage(features map[string]string, covered map[string]bool) []error {
	var problems []error
	for id, release := range features {
		if release == "v0.1" && !covered[id] {
			problems = append(problems, fmt.Errorf("%s: v0.1 PRD feature absent from OpenAPI and §5.3", id))
		}
	}
	for id := range covered {
		if release, found := features[id]; !found {
			problems = append(problems, fmt.Errorf("v0.1 contract: %s absent from PRD", id))
		} else if release != "v0.1" {
			problems = append(problems, fmt.Errorf("%s: v0.1 contract has PRD release %s", id, release))
		}
	}
	return problems
}

func (row architectureOperation) matches(op Operation) bool {
	if row.release != "v0.1" || op.Stability != "alpha" || row.route != op.Method+" "+strings.TrimPrefix(op.Path, "/api/v1") ||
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

func readFeatures(reader io.Reader) (map[string]string, error) {
	features := make(map[string]string)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		columns := strings.Split(line, "|")
		if len(columns) > 6 && featureID.MatchString(strings.TrimSpace(columns[1])) {
			release := strings.TrimSpace(columns[5])
			if release == "" {
				release = "-"
			}
			line = strings.TrimSpace(columns[1]) + " " + release
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !featureID.MatchString(fields[0]) {
			continue
		}
		if len(fields) != 2 || fields[1] != "-" && !releaseToken.MatchString(fields[1]) {
			return nil, fmt.Errorf("%s: missing or invalid PRD first release", line)
		}
		if _, duplicate := features[fields[0]]; duplicate {
			return nil, fmt.Errorf("%s: duplicate PRD feature ID", fields[0])
		}
		features[fields[0]] = fields[1]
	}
	return features, scanner.Err()
}

func checkFeatures(id string, features []string, known map[string]string) []error {
	var problems []error
	for _, feature := range features {
		if _, ok := known[feature]; !ok {
			problems = append(problems, fmt.Errorf("%s: %s absent from PRD", id, feature))
		}
	}
	return problems
}
