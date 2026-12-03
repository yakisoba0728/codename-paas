package cli

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/spf13/cobra"
)

type SavedContext struct {
	SSH           SSHConnection `json:"-"`
	Name          string        `json:"name"`
	Server        string        `json:"server"`
	Organization  string        `json:"organization,omitempty"`
	Project       string        `json:"project,omitempty"`
	Environment   string        `json:"environment,omitempty"`
	Output        string        `json:"output,omitempty"`
	CredentialRef string        `json:"-"`
}

type ContextStore interface {
	Active(context.Context) (string, error)
	Load(context.Context, string) (SavedContext, error)
	List(context.Context) ([]SavedContext, error)
	Use(context.Context, string) error
}

func (s *session) selected(ctx context.Context) (SavedContext, error) {
	name := first(s.context, s.Getenv("CODENAME_CONTEXT"))
	if s.Contexts == nil {
		if name != "" {
			return SavedContext{}, issue(errcode.CLI001, "context", "")
		}
		return SavedContext{}, nil
	}
	if name == "" {
		active, err := s.Contexts.Active(ctx)
		if err != nil {
			return SavedContext{}, issue(errcode.CLI001, "context", "")
		}
		name = active
	}
	if name == "" {
		return SavedContext{}, nil
	}
	saved, err := s.Contexts.Load(ctx, name)
	if err != nil || !validContext(saved) {
		return SavedContext{}, issue(errcode.CLI001, "context", "")
	}
	return saved, nil
}

func (s *session) target(saved SavedContext, scopes map[string]string, accept string) (Connection, error) {
	serverEnv := s.Getenv("CODENAME_SERVER")
	server, ok := origin(first(s.server, serverEnv, saved.Server))
	if !ok {
		return Connection{}, issue(errcode.CLI001, "server", "")
	}
	if saved.Server != "" {
		stored, _ := origin(saved.Server)
		if stored != server || disagrees(saved.Organization, scopes["org-id"]) {
			return Connection{}, issue(errcode.CLI001, "conflict", "")
		}
	}
	ssh := saved.SSH
	ssh.NonInteractive = s.nonInteractive || s.Getenv("CODENAME_NONINTERACTIVE") == "1"
	link := Connection{SSH: ssh, Origin: server, Organization: scopes["org-id"], Project: scopes["project-id"], Environment: scopes["environment-id"], Language: s.language, Accept: accept}
	return link, nil
}

func (s *session) connect(ctx context.Context, saved SavedContext, scopes map[string]string, accept string) (Connection, error) {
	link, err := s.target(saved, scopes, accept)
	if err != nil {
		return Connection{}, err
	}
	token := s.Getenv("CODENAME_TOKEN")
	if token != "" {
		bound, _ := origin(s.Getenv("CODENAME_SERVER"))
		if bound != link.Origin || disagrees(s.Getenv("CODENAME_ORG"), link.Organization) {
			return Connection{}, issue(errcode.CLI001, "conflict", "")
		}
		link.Credential = secretvalue.New([]byte(token))
		return link, nil
	}
	if saved.CredentialRef != "" {
		if s.LoadCredential == nil {
			return Connection{}, issue(errcode.AUTH001, "credential", "")
		}
		credential, err := s.LoadCredential(ctx, saved.CredentialRef)
		if err != nil {
			credential.Destroy()
			return Connection{}, issue(errcode.AUTH001, "credential", "")
		}
		link.Credential = credential
	}
	return link, nil
}

func (s *session) scopes(saved SavedContext) map[string]string {
	return map[string]string{
		"org-id":         first(s.org, s.Getenv("CODENAME_ORG"), saved.Organization),
		"project-id":     first(s.project, s.Getenv("CODENAME_PROJECT"), saved.Project),
		"environment-id": first(s.environment, s.Getenv("CODENAME_ENVIRONMENT"), saved.Environment),
	}
}

func (s *session) addContexts(ctx context.Context, root *cobra.Command) {
	list := ensureCommand(root, "context list")
	list.RunE = func(cmd *cobra.Command, _ []string) error {
		return s.localContext(func() (any, error) {
			contexts, err := s.Contexts.List(ctx)
			slices.SortFunc(contexts, func(a, b SavedContext) int { return strings.Compare(a.Name, b.Name) })
			if contexts == nil {
				contexts = []SavedContext{}
			}
			return contexts, err
		})
	}
	show := ensureCommand(root, "context show")
	show.RunE = func(cmd *cobra.Command, _ []string) error {
		return s.localContext(func() (any, error) {
			saved, err := s.selected(ctx)
			if err == nil && saved == (SavedContext{}) {
				err = issue(errcode.CLI001, "context", "")
			}
			return saved, err
		})
	}
	use := ensureCommand(root, "context use")
	use.Args = func(_ *cobra.Command, args []string) error {
		if len(args) != 1 {
			return issue(errcode.CLI001, "arguments", "")
		}
		return nil
	}
	use.RunE = func(cmd *cobra.Command, args []string) error {
		return s.localContext(func() (any, error) {
			saved, err := s.Contexts.Load(ctx, args[0])
			if err != nil || !validContext(saved) {
				return nil, issue(errcode.CLI001, "context", "")
			}
			return saved, s.Contexts.Use(ctx, args[0])
		})
	}
}

func (s *session) localContext(selectContext func() (any, error)) error {
	if s.Contexts == nil {
		return issue(errcode.CLI001, "context", "")
	}
	if err := s.setOutput(""); err != nil {
		return err
	}
	value, err := selectContext()
	if err != nil {
		return issue(errcode.CLI001, "context", "")
	}
	switch value := value.(type) {
	case SavedContext:
		if !validContext(value) {
			return issue(errcode.CLI001, "context", "")
		}
	case []SavedContext:
		for _, entry := range value {
			if !validContext(entry) {
				return issue(errcode.CLI001, "context", "")
			}
		}
	}
	return s.writeValue(value, protector{s.Getenv("CODENAME_TOKEN")})
}

func validContext(saved SavedContext) bool {
	_, ok := origin(saved.Server)
	return ok && !slices.ContainsFunc([]string{saved.Organization, saved.Project, saved.Environment}, func(id string) bool {
		return id != "" && validate.UUID(id) != nil
	})
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func disagrees(a, b string) bool {
	return a != "" && b != "" && !strings.EqualFold(a, b)
}

func origin(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.EscapedPath() != "" && parsed.EscapedPath() != "/" {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, true
}
