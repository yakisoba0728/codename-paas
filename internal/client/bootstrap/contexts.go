package bootstrap

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const contextsName = "contexts.json"
const maxContextBytes = 64 << 10
const maxCABytes = 1 << 20

var (
	errContext = errors.New("invalid context configuration")
	contextKey = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

type contextFile struct {
	Active   string                  `json:"active,omitempty"`
	Contexts map[string]contextEntry `json:"contexts"`
}

type contextEntry struct {
	SSH           *cli.SSHConnection `json:"ssh,omitempty"`
	Server        string             `json:"server"`
	Organization  string             `json:"organization,omitempty"`
	Project       string             `json:"project,omitempty"`
	Environment   string             `json:"environment,omitempty"`
	Output        string             `json:"output,omitempty"`
	CredentialRef string             `json:"credentialRef,omitempty"`
	CAFile        string             `json:"caFile,omitempty"`
}

type contextStore struct {
	dir      string
	selected contextEntry
}

func (entry contextEntry) saved(name string) cli.SavedContext {
	var ssh cli.SSHConnection
	if entry.SSH != nil {
		ssh = *entry.SSH
	}
	return cli.SavedContext{SSH: ssh,
		Name: name, Server: entry.Server, Organization: entry.Organization, Project: entry.Project,
		Environment: entry.Environment, Output: entry.Output, CredentialRef: entry.CredentialRef,
	}
}

func (store *contextStore) Active(ctx context.Context) (string, error) {
	file, err := store.read(ctx)
	return file.Active, err
}

func (store *contextStore) Load(ctx context.Context, name string) (cli.SavedContext, error) {
	file, err := store.read(ctx)
	if err != nil {
		return cli.SavedContext{}, err
	}
	entry, found := file.Contexts[name]
	if !found {
		return cli.SavedContext{}, errContext
	}
	store.selected = entry
	return entry.saved(name), nil
}

func (store *contextStore) List(ctx context.Context) ([]cli.SavedContext, error) {
	file, err := store.read(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]cli.SavedContext, 0, len(file.Contexts))
	for name, entry := range file.Contexts {
		list = append(list, entry.saved(name))
	}
	return list, nil
}

func (store *contextStore) Use(ctx context.Context, name string) error {
	root, err := store.open()
	if err != nil {
		return errContext
	}
	defer func() { _ = root.Close() }()
	file, err := readContexts(ctx, root)
	if _, found := file.Contexts[name]; err != nil || !found {
		return errContext
	}
	file.Active = name
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil || len(data)+1 > maxContextBytes {
		return errContext
	}
	return writeContexts(ctx, root, append(data, '\n'))
}

func (store *contextStore) saveSSH(ctx context.Context, saved cli.SavedContext, ssh cli.SSHConnection) error {
	if ssh.Endpoint == "" {
		return nil
	}
	ssh, err := storedSSH(ssh)
	if err != nil {
		return err
	}
	if store.selected.SSH != nil && *store.selected.SSH == ssh {
		return nil
	}
	root, err := store.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := readContexts(ctx, root)
	entry, found := file.Contexts[saved.Name]
	if err != nil || !found || !reflect.DeepEqual(entry, store.selected) {
		return errContext
	}
	entry.SSH = &ssh
	file.Contexts[saved.Name] = entry
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil || len(data)+1 > maxContextBytes {
		return errContext
	}
	return writeContexts(ctx, root, append(data, '\n'))
}

func (store *contextStore) open() (*os.Root, error) {
	if store.dir == "" {
		return nil, errContext
	}
	root, err := os.OpenRoot(store.dir)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !owned(info) || info.Mode().Perm()&0o022 != 0 {
		_ = root.Close()
		return nil, errContext
	}
	return root, nil
}

func (store *contextStore) read(ctx context.Context) (contextFile, error) {
	root, err := store.open()
	switch {
	case errors.Is(err, os.ErrNotExist):
		return contextFile{}, nil
	case err != nil:
		return contextFile{}, errContext
	}
	defer func() { _ = root.Close() }()
	return readContexts(ctx, root)
}

func readContexts(ctx context.Context, root *os.Root) (contextFile, error) {
	if err := ctx.Err(); err != nil {
		return contextFile{}, err
	}
	data, err := readFile(root, contextsName, maxContextBytes, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return contextFile{}, nil
	}
	var file contextFile
	if err != nil || jsonv2.Unmarshal(data, &file, jsonv2.RejectUnknownMembers(true)) != nil || file.Contexts == nil {
		return contextFile{}, errContext
	}
	if _, found := file.Contexts[file.Active]; file.Active != "" && !found {
		return contextFile{}, errContext
	}
	for name, entry := range file.Contexts {
		server, err := rest.Origin(entry.Server)
		if !validContextKey(name) || err != nil || !strings.HasPrefix(server, "https://") || !entry.valid() {
			return contextFile{}, errContext
		}
		entry.Server = server
		file.Contexts[name] = entry
	}
	return file, nil
}

func (entry contextEntry) valid() bool {
	if entry.CredentialRef != "" && !validContextKey(entry.CredentialRef) {
		return false
	}
	for _, scope := range []string{entry.Organization, entry.Project, entry.Environment} {
		if scope != "" && validate.UUID(scope) != nil {
			return false
		}
	}
	return entry.CAFile == "" || validate.RelativePath(entry.CAFile) == nil
}

func validContextKey(value string) bool {
	return contextKey.MatchString(value) && !strings.HasPrefix(value, "cdn_")
}

func readFile(root *os.Root, name string, limit int64, mode os.FileMode) ([]byte, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !fileAllowed(info, mode, limit) {
		return nil, errContext
	}
	file, err := root.OpenFile(name, readFlags, 0)
	if err != nil {
		return nil, errContext
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !fileAllowed(opened, mode, limit) || !os.SameFile(info, opened) {
		return nil, errContext
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errContext
	}
	return data, nil
}

func fileAllowed(info os.FileInfo, mode os.FileMode, limit int64) bool {
	if !info.Mode().IsRegular() || info.Size() > limit {
		return false
	}
	if mode == 0o600 {
		return info.Mode() == mode && owned(info)
	}
	return info.Mode().Perm()&0o022 == 0 && trustedCA(info)
}

func writeContexts(ctx context.Context, root *os.Root, data []byte) error {
	key, _ := (id.Random{}).New()
	name := ".contexts-" + key.String()
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errContext
	}
	defer func() { _ = root.Remove(name) }()
	writeErr := file.Chmod(0o600)
	if writeErr == nil {
		_, writeErr = file.Write(data)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || ctx.Err() != nil || root.Rename(name, contextsName) != nil {
		return errContext
	}
	return nil
}

func (store *contextStore) ca(server string, getenv func(string) string) ([]byte, error) {
	if store.selected.CAFile != "" {
		root, err := store.open()
		if err != nil {
			return nil, errContext
		}
		defer func() { _ = root.Close() }()
		return readFile(root, store.selected.CAFile, maxCABytes, 0)
	}
	path := getenv("CODENAME_CA_FILE")
	if path == "" {
		return nil, nil
	}
	bound, err := rest.Origin(getenv("CODENAME_SERVER"))
	if err != nil || bound != server || !filepath.IsAbs(path) {
		return nil, errContext
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errContext
	}
	defer func() { _ = root.Close() }()
	return readFile(root, filepath.Base(path), maxCABytes, 0)
}

func (store *contextStore) saveSession(ctx context.Context, saved cli.SavedContext, link cli.Connection, credentials credentialStore, value secretvalue.Value) error {
	name := saved.Name
	if name == "" {
		name = "default"
	}
	if err := os.MkdirAll(store.dir, 0o700); err != nil {
		return err
	}
	root, err := store.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := readContexts(ctx, root)
	if err != nil {
		return err
	}
	if file.Contexts == nil {
		file.Contexts = make(map[string]contextEntry)
	}
	entry := file.Contexts[name]
	if entry.Server != "" && (entry.Server != link.Origin || entry.Organization != "" && !strings.EqualFold(entry.Organization, link.Organization)) {
		return errContext
	}
	entry.Server, entry.Organization = link.Origin, link.Organization
	if link.SSH.Endpoint != "" {
		ssh, err := storedSSH(link.SSH)
		if err != nil {
			return err
		}
		entry.SSH = &ssh
	}
	entry.CredentialRef = "session"
	file.Contexts[name], file.Active = entry, name
	data, err := json.Marshal(file)
	if err != nil || len(data)+1 > maxContextBytes {
		return errContext
	}
	if err := credentials.store(ctx, entry, value); err != nil {
		return err
	}
	return writeContexts(ctx, root, append(data, '\n'))
}

func storedSSH(ssh cli.SSHConnection) (cli.SSHConnection, error) {
	if ssh.IdentityPath != "" {
		path, err := filepath.Abs(ssh.IdentityPath)
		if err != nil {
			return cli.SSHConnection{}, errContext
		}
		ssh.IdentityPath = path
	}
	ssh.Fingerprint = ""
	ssh.NonInteractive = false
	return ssh, nil
}
