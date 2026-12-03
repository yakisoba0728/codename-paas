package identity_test

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
)

type operation struct {
	action     model.Action
	permission string
	risk       model.Risk
	toolsets   []string
}

func TestPolicyCatalogMatchesOpenAPI(t *testing.T) {
	file, err := os.Open("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	var current operation
	count := 0
	check := func() {
		if current.action == "" {
			return
		}
		count++
		rule, found := policy.Lookup(current.action)
		if !found || rule.Permission != current.permission || rule.Risk != current.risk || !slices.Equal(rule.Toolsets, current.toolsets) {
			t.Errorf("%s policy mismatch: %#v", current.action, rule)
		}
	}
	scanner := bufio.NewScanner(file)
	inToolset := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "components:" {
			break
		}
		if value, found := strings.CutPrefix(line, "      operationId: "); found {
			check()
			current = operation{action: model.Action(value)}
		}
		inToolset = current.readMetadata(line, inToolset)
	}
	check()
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if count < 100 {
		t.Fatalf("only %d operations were compared", count)
	}
}

func (o *operation) readMetadata(line string, inToolset bool) bool {
	if value, found := strings.CutPrefix(line, "      x-codename-policy: "); found {
		o.permission = value
	}
	if value, found := strings.CutPrefix(line, "      x-codename-risk: "); found {
		o.risk = model.Risk(value)
	}
	if value, found := strings.CutPrefix(line, "        - "); inToolset && found {
		o.toolsets = append(o.toolsets, value)
		return true
	}
	return line == "        toolset:"
}
