package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type CLI struct {
	Flow           string            `yaml:"flow" json:"flow"`
	Then           []string          `yaml:"then" json:"then,omitempty"`
	Flags          map[string]string `yaml:"flags" json:"flags,omitempty"`
	Command        string            `yaml:"command" json:"command,omitempty"`
	Aliases        []string          `yaml:"aliases" json:"aliases,omitempty"`
	Transport      string            `yaml:"transport" json:"transport,omitempty"`
	ExcludedReason string            `yaml:"excludedReason" json:"excludedReason,omitempty"`
}

type MCP struct {
	Exposure string   `yaml:"exposure" json:"exposure"`
	Name     string   `yaml:"name" json:"name,omitempty"`
	Toolset  []string `yaml:"toolset" json:"toolset,omitempty"`
	Reason   string   `yaml:"reason" json:"reason,omitempty"`
}

type Operation struct {
	ID        string   `yaml:"operationId" json:"operationId"`
	Method    string   `yaml:"-" json:"method"`
	Path      string   `yaml:"-" json:"path"`
	Stability string   `yaml:"x-stability" json:"stability"`
	Policy    string   `yaml:"x-codename-policy" json:"policy"`
	Risk      string   `yaml:"x-codename-risk" json:"risk"`
	Features  []string `yaml:"x-codename-feature-ids" json:"features"`
	CLI       CLI      `yaml:"x-codename-cli" json:"cli"`
	MCP       MCP      `yaml:"x-codename-mcp" json:"mcp"`
}

type Catalog []Operation

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
var operationID = regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
var toolName = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func ReadOpenAPI(r io.Reader) (Catalog, error) {
	var spec struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components yaml.Node                       `yaml:"components"`
	}
	if err := yaml.NewDecoder(r).Decode(&spec); err != nil {
		return nil, err
	}
	var catalog Catalog
	for path, item := range spec.Paths {
		for _, method := range methods {
			node, ok := item[method]
			if !ok {
				continue
			}
			var operation Operation
			if err := node.Decode(&operation); err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
			operation.Path, operation.Method = path, strings.ToUpper(method)
			if err := checkCLIFlags(operation, &node, &spec.Components); err != nil {
				return nil, err
			}
			catalog = append(catalog, operation)
		}
	}
	slices.SortFunc(catalog, func(a, b Operation) int { return cmp.Compare(a.ID, b.ID) })
	return catalog, catalog.Validate()
}

func ReadCatalog(r io.Reader) (Catalog, error) {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected exactly one catalog")
	}
	return catalog, catalog.Validate()
}

func (catalog Catalog) Validate() error {
	if len(catalog) == 0 {
		return errors.New("operation catalog is empty")
	}
	ids, tools := make(map[string]bool), make(map[string]bool)
	var problems []error
	for _, op := range catalog {
		if !operationID.MatchString(op.ID) || ids[op.ID] {
			problems = append(problems, fmt.Errorf("missing, invalid or duplicate operation ID %q at %s %s", op.ID, op.Method, op.Path))
		}
		ids[op.ID] = true
		if err := op.validate(); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", op.ID, err))
		}
		if op.MCP.Exposure == "tool" {
			if tools[op.MCP.Name] {
				problems = append(problems, fmt.Errorf("duplicate MCP tool %q", op.MCP.Name))
			}
			tools[op.MCP.Name] = true
		}
	}
	return errors.Join(append(problems, catalog.checkFollowUps())...)
}

func (op Operation) validate() error {
	if !slices.Contains(methods, strings.ToLower(op.Method)) || !strings.HasPrefix(op.Path, "/") ||
		strings.TrimSpace(op.Stability) == "" || strings.TrimSpace(op.Policy) == "" || len(op.Features) == 0 || !unique(op.Features) ||
		!slices.Contains([]string{"read", "safe", "change", "sensitive", "destructive"}, op.Risk) {
		return errors.New("incomplete REST operation metadata")
	}
	return errors.Join(op.CLI.validate(), op.MCP.validate(op.Risk == "read"), op.checkFlow())
}

func (c CLI) validate() error {
	c = normalizeCLI(c)
	if strings.TrimSpace(c.Command) == "" {
		if strings.TrimSpace(c.ExcludedReason) == "" || len(c.Aliases) != 0 || c.Transport != "" {
			return errors.New("CLI command or exclusive exclusion reason required")
		}
		return nil
	}
	if c.ExcludedReason != "" || !unique(append([]string{c.Command}, c.Aliases...)) ||
		c.Transport != "" && c.Transport != "unix" {
		return errors.New("invalid CLI mapping")
	}
	return nil
}

func (m MCP) validate(read bool) error {
	switch m.Exposure {
	case "tool":
		if !toolName.MatchString(m.Name) || m.Reason != "" || len(m.Toolset) == 0 ||
			!unique(m.Toolset) || !validToolsets(m.Toolset) || slices.Contains(m.Toolset, "read") != read {
			return errors.New("invalid MCP tool name, toolset or risk mapping")
		}
	case "excluded", "deferred":
		if strings.TrimSpace(m.Reason) == "" || m.Name != "" || len(m.Toolset) != 0 {
			return errors.New("MCP exclusion or deferral requires an exclusive reason")
		}
	default:
		return errors.New("missing MCP exposure")
	}
	return nil
}

func unique(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == "" || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

// Compare reports both missing and extra operations and every mismatched surface.
func Compare(spec, surface Catalog) error {
	known := make(map[string]Operation, len(surface))
	for _, op := range surface {
		known[op.ID] = op
	}
	var problems []error
	for _, op := range spec {
		other, ok := known[op.ID]
		if !ok {
			problems = append(problems, fmt.Errorf("%s: missing from surface catalog", op.ID))
			continue
		}
		delete(known, op.ID)
		if !reflect.DeepEqual(normalizeCLI(op.CLI), normalizeCLI(other.CLI)) {
			problems = append(problems, fmt.Errorf("%s: CLI mapping differs", op.ID))
		}
		if !reflect.DeepEqual(op.MCP, other.MCP) {
			problems = append(problems, fmt.Errorf("%s: MCP mapping differs", op.ID))
		}
		op.CLI, other.CLI, op.MCP, other.MCP = CLI{}, CLI{}, MCP{}, MCP{}
		if !reflect.DeepEqual(op, other) {
			problems = append(problems, fmt.Errorf("%s: REST operation metadata differs", op.ID))
		}
	}
	var extras []string
	for id := range known {
		extras = append(extras, id)
	}
	slices.Sort(extras)
	for _, id := range extras {
		problems = append(problems, fmt.Errorf("%s: absent from OpenAPI", id))
	}
	return errors.Join(problems...)
}

func validToolsets(toolsets []string) bool {
	for _, name := range toolsets {
		if !slices.Contains([]string{"read", "deploy", "config", "routes", "servers", "backups"}, name) {
			return false
		}
	}
	return true
}
