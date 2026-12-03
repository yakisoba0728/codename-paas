package cli

//go:generate go run ./generate

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/spf13/cobra"
)

const operationIDs = "codename.operations"

type Operation struct {
	ID             string
	Command        string
	Aliases        []string
	Transport      string
	ExcludedReason string
	Flow           string
	Then           []string
	Flags          map[string]string
}

func Catalog() []Operation {
	catalog := make([]Operation, len(operations))
	for i, op := range operations {
		catalog[i] = op.Operation
		catalog[i].Aliases = slices.Clone(op.Aliases)
		catalog[i].Then = slices.Clone(op.Then)
		catalog[i].Flags = maps.Clone(op.Flags)
	}
	return catalog
}

type Options struct {
	Stdin            io.Reader
	Stdout, Stderr   io.Writer
	Getenv           func(string) string
	Contexts         ContextStore
	LoadCredential   func(context.Context, string) (secretvalue.Value, error)
	NewClient        func(context.Context, Connection) (client.ClientInterface, error)
	CanPrompt        bool
	ReadSecret       func(string) ([]byte, error)
	ReadConfirmation func(string) (string, error)
	SaveSession      func(context.Context, SavedContext, Connection, secretvalue.Value) error
	ClearSession     func(context.Context, SavedContext) error
	SaveToken        func(context.Context, Connection, string, secretvalue.Value) error
	ConfirmChange    func(context.Context) (bool, error)
	ReadJoinTOTP     func(context.Context) (string, error)
	ReadTOTP         func(context.Context) (string, error)
}

type Connection struct {
	Origin, Organization, Project, Environment, Language, Accept string
	Credential                                                   secretvalue.Value
	SSH                                                          SSHConnection
}

type SSHConnection struct {
	Endpoint       string `json:"endpoint"`
	IdentityPath   string `json:"identityPath,omitempty"`
	RemotePort     string `json:"remotePort,omitempty"`
	Fingerprint    string `json:"-"`
	NonInteractive bool   `json:"-"`
}

type session struct {
	Options
	context, server, org, project, environment string
	output, language                           string
	nonInteractive                             bool
	streamStarted                              bool
	explicitLanguage                           bool
}

type operation struct {
	exposed bool
	Operation
	paths   []string
	headers []string
	query   []queryFlag
	body    bool
	call    func(context.Context, client.ClientInterface, request) (reply, error)
}

type queryFlag struct{ flag, wire, kind string }

type request struct {
	ids          []client.UID
	planKey      string
	stepUp       string
	tailnet      bool
	join         *tailnetClaim
	params, body []byte
}

type reply struct {
	status int
	mime   string
	body   io.ReadCloser
}

func New(ctx context.Context, options Options) *cobra.Command {
	root, _ := newCommand(ctx, nil, options)
	return root
}

func Run(ctx context.Context, args []string, options Options) int {
	root, state := newCommand(ctx, args, options)
	// Cobra treats nil arguments as an instruction to read process arguments.
	root.SetArgs(append([]string{}, args...))
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--lang" || strings.HasPrefix(arg, "--lang=") {
			state.explicitLanguage = true
			break
		}
	}
	err := root.ExecuteContext(ctx)
	var exit exitStatus
	if errors.As(err, &exit) {
		return int(exit)
	}
	if err != nil {
		return state.report(err)
	}
	return 0
}

func newCommand(ctx context.Context, args []string, options Options) (*cobra.Command, *session) {
	if options.Getenv == nil {
		options.Getenv = os.Getenv
	}
	if options.Stdin == nil {
		options.Stdin = strings.NewReader("")
	}
	if options.Stdout == nil {
		options.Stdout = io.Discard
	}
	if options.Stderr == nil {
		options.Stderr = io.Discard
	}
	state := &session{Options: options, language: Language(args, options.Getenv)}
	root := &cobra.Command{
		Use:               "codename",
		Short:             state.t("ui.codename-management-cli"),
		SilenceUsage:      true,
		SilenceErrors:     true,
		Args:              noArgs,
		RunE:              func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetContext(ctx)
	root.SetIn(options.Stdin)
	root.SetOut(options.Stdout)
	root.SetErr(options.Stderr)
	root.SetHelpCommand(&cobra.Command{Use: "help", Hidden: true})
	root.PersistentFlags().BoolP("help", "h", false, state.t("help.help"))
	state.setHelp(root)
	flags := root.PersistentFlags()
	flags.StringVar(&state.context, "context", "", state.t("ui.saved-context"))
	flags.StringVar(&state.server, "server", "", state.t("ui.management-https-origin"))
	flags.StringVar(&state.org, "org", "", state.t("ui.organization-id"))
	flags.StringVar(&state.project, "project", "", state.t("ui.project-id"))
	flags.StringVar(&state.environment, "environment", "", state.t("ui.environment-id"))
	flags.StringVarP(&state.output, "output", "o", "", state.t("ui.output-format-table-json-yaml-ndjson"))
	flags.StringVar(&state.language, "lang", state.language, state.t("ui.message-language-en-ko"))
	flags.BoolVar(&state.nonInteractive, "non-interactive", false, state.t("ui.disable-prompts"))

	groups := groupOperations()
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		state.bind(ctx, ensureCommand(root, name), groups[name])
	}
	state.addContexts(ctx, root)
	state.addHumanCommands(ctx, root)
	return root, state
}

func groupOperations() map[string][]operation {
	groups := make(map[string][]operation)
	for _, op := range operations {
		if op.Command != "" && op.Transport == "" {
			name, _, _ := strings.Cut(op.Command, " --")
			groups[name] = append(groups[name], op)
		}
	}
	for _, group := range maps.Clone(groups) {
		for _, op := range group {
			for _, alias := range op.Aliases {
				if _, exists := groups[alias]; exists {
					panic("duplicate CLI alias: " + alias)
				}
				groups[alias] = group
			}
		}
	}
	return groups
}

func ensureCommand(root *cobra.Command, path string) *cobra.Command {
	current := root
	for _, word := range strings.Fields(path) {
		var child *cobra.Command
		for _, candidate := range current.Commands() {
			if candidate.Name() == word {
				child = candidate
				break
			}
		}
		if child == nil {
			child = &cobra.Command{
				Use:  word,
				Args: noArgs,
				RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
			}
			current.AddCommand(child)
		}
		current = child
	}
	return current
}

func (s *session) bind(ctx context.Context, cmd *cobra.Command, group []operation) {
	ids := make([]string, 0, len(group))
	var primary operation

	for _, op := range group {
		ids = append(ids, op.ID)
		if op.exposed && !strings.Contains(op.Command, " --") && (op.call != nil || specialCommand(op.ID)) {
			primary = op
		}
	}
	cmd.Annotations = map[string]string{operationIDs: strings.Join(ids, ",")}
	s.commandHelp(cmd, group)
	if primary.ID == "" {
		cmd.Hidden = true
		cmd.RunE = func(*cobra.Command, []string) error { return issue(errcode.CLI001, "unavailable", "") }
		return
	}
	s.addOperationFlags(cmd, primary)
	cmd.Args = func(_ *cobra.Command, args []string) error {
		if len(args) > 1 || len(args) == 1 && len(primary.paths) == 0 && primary.ID != "applyChangePlan" && primary.ID != "planSecretSet" {
			return issue(errcode.CLI001, "arguments", "")
		}
		return nil
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return s.execute(ctx, cmd, args, primary)
	}
}

func specialCommand(id string) bool {
	switch id {
	case "applyChangePlan", "planSecretSet", "startLogin", "reauthenticate":
		return true
	default:
		return false
	}
}

func noArgs(_ *cobra.Command, args []string) error {
	if len(args) != 0 {
		return issue(errcode.CLI001, "arguments", "")
	}
	return nil
}
