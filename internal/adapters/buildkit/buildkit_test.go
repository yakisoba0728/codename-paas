package buildkit

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const testDocker = "/usr/bin/true"

var errFake = errors.New("fixture command failed")

type argvFixture struct {
	t      *testing.T
	cancel context.CancelFunc
	failAt string
	// failTimes limits failAt to its first failTimes runs when positive.
	failTimes int
	failed    int
	stderr    string
	// openOnRestart opens the anchor filter when the build container starts a second time.
	openOnRestart  bool
	starts         int
	corrupt        bool
	badID          bool
	noID           bool
	removed        bool
	networkRemoved bool
	commands       []string
	createArgs     []string
	anchorFilter   string
	hostFilter     string
	// openedLayer names the network layer, "anchor" or "host", whose rules read back with the protected destination
	// accepted, every rule in its place.
	openedLayer string
}

func (fixture *argvFixture) Run(ctx context.Context, stdin []byte, args ...string) (execargv.Result, error) {
	fixture.t.Helper()
	if ctx.Err() != nil {
		return execargv.Result{}, ctx.Err()
	}
	operation := commandName(args)
	if operation == "wait" {
		if fixture.failAt == "wait" {
			return execargv.Result{}, errFake
		}
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	}
	fixture.commands = append(fixture.commands, operation)
	if operation == "export" && fixture.failAt == "wait" {
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	}
	if fixture.injectFailure(operation) {
		if fixture.cancel != nil {
			fixture.cancel()
		}
		return execargv.Result{Stderr: []byte(fixture.stderr)}, errFake
	}
	switch operation {
	case "network ls":
		if fixture.failAt != "network create" {
			return execargv.Result{Stdout: []byte(strings.Repeat("b", 64))}, nil
		}
	case "network rm":
		fixture.networkRemoved = true
	case "oom counter":
		return execargv.Result{Stdout: []byte("oom_kill 0")}, nil
	case "inspect":
		return execargv.Result{Stdout: []byte("false false")}, nil
	case "create":
		fixture.createArgs = slices.Clone(args)
		fixture.checkCreate(args)
	case "filter install":
		fixture.anchorFilter = fixture.readBack("anchor", restorePolicies(string(stdin)))
	case "filter read":
		return execargv.Result{Stdout: []byte(fixture.anchorFilter)}, nil
	case "run":
		return fixture.runFilterHelper(stdin, args), nil
	case "start":
		fixture.start()
	case "prune":
		fixture.checkPrune(args)
	case "secret":
		fixture.checkSecret(stdin, args)
	case "export":
		fixture.export(args)
	case "ls":
		if strings.HasSuffix(args[8], "-net$") || fixture.noID {
			return execargv.Result{}, nil
		}
		if fixture.badID {
			return execargv.Result{Stdout: []byte("not-an-id")}, nil
		}
		return execargv.Result{Stdout: []byte(strings.Repeat("a", 64))}, nil
	case "rm":
		if !slices.Equal(args[5:], []string{"--force", "--volumes", strings.Repeat("a", 64)}) {
			fixture.t.Errorf("unexpected cleanup argv: %v", args)
		}
		fixture.removed = true
	}
	return execargv.Result{}, nil
}

// injectFailure reports whether operation fails on this run.
func (fixture *argvFixture) injectFailure(operation string) bool {
	if operation != fixture.failAt || (fixture.failTimes > 0 && fixture.failed >= fixture.failTimes) {
		return false
	}
	fixture.failed++
	return true
}

func (fixture *argvFixture) start() {
	fixture.starts++
	if fixture.starts == 2 && fixture.openOnRestart {
		fixture.anchorFilter = strings.Replace(fixture.anchorFilter, "-d 203.0.113.1/32 -j REJECT", "-d 203.0.113.1/32 -j ACCEPT", 1)
	}
}

func (fixture *argvFixture) checkPrune(args []string) {
	fixture.t.Helper()
	if !slices.Contains(args, "--keep-storage=2048") || !slices.Contains(args, "--all") {
		fixture.t.Errorf("missing scoped cache retention policy: %v", args)
	}
}

func (fixture *argvFixture) runFilterHelper(stdin []byte, args []string) execargv.Result {
	if slices.Contains(args, "--noflush") {
		fixture.hostFilter = fixture.readBack("host", string(stdin))
	}
	return fixtureHostFilter(stdin, args, fixture.hostFilter)
}

// readBack returns the rules that the fixture reads back for a network layer: the installed rules, or, when openedLayer
// names the layer, the same rules with the protected destination of testBuild accepted instead of rejected.
func (fixture *argvFixture) readBack(layer, rules string) string {
	fixture.t.Helper()
	const rejected = "-d 203.0.113.1/32 -j REJECT"
	if fixture.openedLayer != layer {
		return rules
	}
	if strings.Count(rules, rejected) != 1 {
		fixture.t.Fatalf("no single rule rejects the protected destination: %q", rules)
	}
	return strings.Replace(rules, rejected, "-d 203.0.113.1/32 -j ACCEPT", 1)
}

func fixtureHostFilter(stdin []byte, args []string, installed string) execargv.Result {
	if !strings.Contains(string(stdin), "iptables -w -S INPUT") {
		return execargv.Result{}
	}
	bridge := args[len(args)-1]
	var output strings.Builder
	output.WriteString("-N " + bridge + "\n")
	for line := range strings.SplitSeq(installed, "\n") {
		switch {
		case strings.HasPrefix(line, "-I "):
			output.WriteString("-A " + strings.Replace(strings.TrimPrefix(line, "-I "), " 1 ", " ", 1) + "\n")
		case strings.HasPrefix(line, "-A "):
			output.WriteString(line + "\n")
		}
	}
	return execargv.Result{Stdout: []byte(output.String())}
}

func commandName(args []string) string {
	if args[3] == "network" {
		return "network " + args[4]
	}
	if args[4] != "exec" {
		return args[4]
	}
	switch {
	case slices.Contains(args, "/sys/fs/cgroup/memory.events"):
		return "oom counter"
	case args[6] == "buildctl" && args[7] == "prune":
		return "prune"
	case slices.Contains(args, "/usr/sbin/iptables-restore"):
		return "filter install"
	case slices.Contains(args, "/usr/sbin/iptables"):
		return "filter read"
	case slices.Contains(args, "-xf"):
		return "secret"
	case slices.Contains(args, "debug"):
		return "ready"
	default:
		return "export"
	}
}

func (fixture *argvFixture) checkCreate(args []string) {
	fixture.t.Helper()
	for _, arg := range []string{"--pull=never", "--network=container:" + args[6] + "-net", "--user=1000:1000", Image, "--entrypoint=rootlesskit", "buildkitd"} {
		if !slices.Contains(args, arg) {
			fixture.t.Errorf("missing required argument %q", arg)
		}
	}
}

func (fixture *argvFixture) checkSecret(stdin []byte, args []string) {
	fixture.t.Helper()
	reader := tar.NewReader(bytes.NewReader(stdin))
	header, err := reader.Next()
	if err != nil || header.Name != "fixture" || header.Mode != 0o400 {
		fixture.t.Fatalf("invalid secret tar: %v, %v", header, err)
	}
	value, err := io.ReadAll(reader)
	if err != nil || string(value) != "canary" || slices.Contains(args, "canary") {
		fixture.t.Fatal("secret was not delivered only in the tar stream")
	}
}

func (fixture *argvFixture) export(args []string) {
	fixture.t.Helper()
	if !slices.Contains(args, "--output=type=oci,dest=/output/image.tar") ||
		slices.Contains(args, "--opt=force-network-mode=none") {
		fixture.t.Errorf("invalid exporter argv: %v", args)
	}
	dir := filepath.Join(filepath.Dir(args[2]), "export")
	root, err := os.OpenRoot(dir)
	if err != nil {
		fixture.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Create(outputName)
	if err != nil {
		fixture.t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	writeArchive(fixture.t, file, fixture.corrupt)
}

var manifest = []byte(`{"schemaVersion":2}`)

func writeArchive(t *testing.T, output io.Writer, corrupt bool) {
	t.Helper()
	digest := sha256.Sum256(manifest)
	fullDigest := "sha256:" + hex.EncodeToString(digest[:])
	index, err := json.Marshal(struct {
		SchemaVersion int
		Manifests     []descriptor
	}{2, []descriptor{{MediaType: manifestType, Digest: fullDigest, Size: int64(len(manifest))}}})
	if err != nil {
		t.Fatal(err)
	}
	content := manifest
	if corrupt {
		content = bytes.Repeat([]byte("x"), len(manifest))
	}
	archive := tar.NewWriter(output)
	for _, entry := range []struct {
		name string
		data []byte
	}{{blobPath(digest), content}, {"index.json", index}} {
		if err := archive.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}

func testBuild(t *testing.T, fixture *argvFixture) (*Builder, Request) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	builder, err := New(Config{DockerPath: testDocker, SocketPath: "/var/run/docker.sock", ArtifactDir: dir, Egress: EgressConfig{
		Protected: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}, DNS: netip.MustParseAddr("1.1.1.1"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	fixture.t = t
	builder.docker = fixture
	builder.imageExists = func(context.Context, string) error { return nil }
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return builder, Request{Trusted: true, ContextDir: input, CacheScope: CacheScope{
		Installation: work.ID{1}, Organization: work.ID{2}, Project: work.ID{3}, Environment: work.ID{4}, TrustGeneration: 1,
	}}
}

func TestBuildCommitsValidatedArtifact(t *testing.T) {
	fixture := new(argvFixture)
	builder, request := testBuild(t, fixture)
	material := secretvalue.New([]byte("canary"))
	t.Cleanup(material.Destroy)
	request.Secrets = map[string]secretvalue.Value{"fixture": material}
	artifact, err := builder.Build(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.Digest != sha256.Sum256(manifest) || !fixture.removed || !fixture.networkRemoved {
		t.Fatalf("bad artifact or missing cleanup: %+v, %v", artifact, fixture.commands)
	}
	entries, err := os.ReadDir(builder.artifactDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(artifact.Path) {
		t.Fatalf("publication leaked staging files: %v, %v", entries, err)
	}
}

func TestBuildStartsDaemonWithPersistentScopedRoot(t *testing.T) {
	fixture := new(argvFixture)
	builder, request := testBuild(t, fixture)
	if _, err := builder.Build(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	const root = "/home/user/.local/share/buildkit"
	if !slices.Contains(fixture.createArgs, "--root="+root) {
		t.Fatal("buildkitd started without an explicit state root")
	}
	if !slices.ContainsFunc(fixture.createArgs, func(arg string) bool {
		return strings.HasPrefix(arg, "type=volume,src=") && strings.HasSuffix(arg, ",dst="+root)
	}) {
		t.Fatal("buildkitd used its disposable state instead of a persistent scope")
	}
	var prunes []int
	for i, command := range fixture.commands {
		if command == "prune" {
			prunes = append(prunes, i)
		}
	}
	export := slices.Index(fixture.commands, "export")
	if !slices.Contains(fixture.createArgs, "--oci-worker-gc-keepstorage=0,0,2048") || len(prunes) != 2 ||
		prunes[0] >= export || export >= prunes[1] || slices.Index(fixture.commands, "stop") <= prunes[1] {
		t.Fatalf("scoped cache was not pruned on both sides of the export: %v", fixture.commands)
	}
}

func TestBuildCleansUpAfterErrors(t *testing.T) {
	cases := []struct {
		name    string
		fixture argvFixture
		want    error
		removed bool
	}{
		{"network creation", argvFixture{failAt: "network create", noID: true}, ErrBuild, false},
		{"network stopped", argvFixture{failAt: "wait"}, ErrBuild, true},
		{"network removal", argvFixture{failAt: "network rm"}, ErrCleanup, true},
		{"filter read", argvFixture{failAt: "filter read", noID: true}, ErrBuild, false},
		{"filter installation", argvFixture{failAt: "filter install", noID: true}, ErrBuild, false},
		{"create", argvFixture{failAt: "create", noID: true}, ErrBuild, false},
		{"start", argvFixture{failAt: "start"}, ErrBuild, true},
		{"ready", argvFixture{failAt: "ready"}, context.Canceled, true},
		{"secret", argvFixture{failAt: "secret"}, ErrBuild, true},
		{"export", argvFixture{failAt: "export"}, ErrBuild, true},
		{"prune", argvFixture{failAt: "prune"}, ErrBuild, true},
		{"cleanup listing", argvFixture{failAt: "ls"}, ErrCleanup, false},
		{"cleanup removal", argvFixture{failAt: "rm"}, ErrCleanup, false},
		{"unexpected cleanup id", argvFixture{badID: true}, ErrCleanup, false},
		{"corrupt output", argvFixture{corrupt: true}, ErrArchive, true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := test.fixture
			builder, request := testBuild(t, &fixture)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.name == "ready" {
				fixture.cancel = cancel
			}
			material := secretvalue.New([]byte("canary"))
			t.Cleanup(material.Destroy)
			request.Secrets = map[string]secretvalue.Value{"fixture": material}
			artifact, err := builder.Build(ctx, request)
			if !errors.Is(err, test.want) || artifact != (Artifact{}) || fixture.removed != test.removed {
				t.Fatalf("build=%+v err=%v commands=%v", artifact, err, fixture.commands)
			}
			entries, readErr := os.ReadDir(builder.artifactDir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, entry := range entries {
				if entry.Name() != isolationMarker || !errors.Is(err, ErrIsolationHeld) {
					t.Fatalf("failure leaked staging: %v", entries)
				}
			}
		})
	}
}

func TestBuildRejectsInputBeforeStarting(t *testing.T) {
	cases := map[string]func(*testing.T, *Builder, *Request){
		"untrusted":     func(_ *testing.T, _ *Builder, request *Request) { request.Trusted = false },
		"relative":      func(_ *testing.T, _ *Builder, request *Request) { request.ContextDir = "." },
		"missing scope": func(_ *testing.T, _ *Builder, request *Request) { request.CacheScope = CacheScope{} },
		"overlap":       func(_ *testing.T, builder *Builder, request *Request) { request.ContextDir = builder.artifactDir },
		"secret id": func(_ *testing.T, _ *Builder, request *Request) {
			request.Secrets = map[string]secretvalue.Value{"bad,id": {}}
		},
		"secret destroyed": func(_ *testing.T, _ *Builder, request *Request) {
			request.Secrets = map[string]secretvalue.Value{"fixture": {}}
		},
		"secret budget": func(t *testing.T, _ *Builder, request *Request) {
			value := secretvalue.New(bytes.Repeat([]byte{1}, maxSecretBytes+1))
			t.Cleanup(value.Destroy)
			request.Secrets = map[string]secretvalue.Value{"fixture": value}
		},
		"missing Dockerfile": func(t *testing.T, _ *Builder, request *Request) {
			if err := os.Remove(filepath.Join(request.ContextDir, "Dockerfile")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := new(argvFixture)
			builder, request := testBuild(t, fixture)
			modify(t, builder, &request)
			if _, err := builder.Build(t.Context(), request); !errors.Is(err, ErrInput) || len(fixture.commands) != 0 {
				t.Fatalf("invalid build reached runtime: %v, %v", err, fixture.commands)
			}
		})
	}
}
