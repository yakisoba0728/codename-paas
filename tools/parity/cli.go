package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

func normalizeCLI(cli CLI) CLI {
	cli.Command = strings.Join(strings.Fields(cli.Command), " ")
	cli.Aliases = slices.Clone(cli.Aliases)
	for i, alias := range cli.Aliases {
		cli.Aliases[i] = strings.Join(strings.Fields(alias), " ")
	}
	return cli
}

func (op Operation) checkFlow() error {
	want := "direct"
	switch {
	case strings.HasPrefix(op.ID, "plan"):
		want = "plan-apply"
	case op.ID == "getAppLogs" || op.ID == "streamOperation":
		want = "stream"
	case op.Method == "GET" || op.Risk == "read":
		want = "read"
	}
	if op.CLI.Flow != want {
		return fmt.Errorf("CLI flow %q must be %q", op.CLI.Flow, want)
	}
	return nil
}

func (catalog Catalog) checkFollowUps() error {
	follow := make(map[string][]string, len(catalog))
	for _, op := range catalog {
		follow[op.ID] = op.CLI.Then
	}
	active, done := make(map[string]bool), make(map[string]bool)
	var visit func(string) error
	visit = func(id string) error {
		if done[id] {
			return nil
		}
		if active[id] {
			return fmt.Errorf("cyclic CLI then at %s", id)
		}
		next, known := follow[id]
		if !known {
			return fmt.Errorf("CLI then references unknown operation %s", id)
		}
		active[id] = true
		for _, ref := range next {
			if err := visit(ref); err != nil {
				return err
			}
		}
		delete(active, id)
		done[id] = true
		return nil
	}
	for _, op := range catalog {
		if err := visit(op.ID); err != nil {
			return err
		}
	}
	return nil
}

var cliFlagName = regexp.MustCompile(`^--[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

func checkCLIFlags(op Operation, node, components *yaml.Node) error {
	body := cliRef(cliChild(node, "requestBody"), components)
	schema := cliChild(cliChild(cliChild(body, "content"), "application/json"), "schema")
	for path, flag := range op.CLI.Flags {
		parts := strings.Split(path, ".")
		if len(parts) < 2 || parts[0] != "body" || !cliFlagName.MatchString(flag) ||
			!cliSchemaPath(schema, components, parts[1:], make(map[*yaml.Node]bool)) {
			return fmt.Errorf("%s: invalid CLI flag %s → %s", op.ID, path, flag)
		}
	}
	return nil
}

func cliChild(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func cliRef(node, components *yaml.Node) *yaml.Node {
	ref := cliChild(node, "$ref")
	if ref == nil {
		return node
	}
	path, local := strings.CutPrefix(ref.Value, "#/components/")
	if !local {
		return nil
	}
	result := components
	for part := range strings.SplitSeq(path, "/") {
		result = cliChild(result, part)
	}
	return result
}

func cliSchemaPath(node, components *yaml.Node, parts []string, active map[*yaml.Node]bool) bool {
	node = cliRef(node, components)
	if node == nil || active[node] {
		return false
	}
	if len(parts) == 0 {
		return true
	}
	active[node] = true
	defer delete(active, node)
	if cliSchemaPath(cliChild(cliChild(node, "properties"), parts[0]), components, parts[1:], active) {
		return true
	}
	for _, keyword := range []string{"allOf", "oneOf", "anyOf"} {
		if branches := cliChild(node, keyword); branches != nil {
			for _, branch := range branches.Content {
				if cliSchemaPath(branch, components, parts, active) {
					return true
				}
			}
		}
	}
	return false
}
