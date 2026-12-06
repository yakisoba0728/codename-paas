package buildkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	Image = "docker.io/moby/buildkit:v0.35.1-rootless@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be"

	resourcePrefix = "cdn-build-"
	buildTimeout   = work.RunBuildTimeout
	commandTimeout = 30 * time.Second
	mountDir       = "/run/codename-secrets"
	outputName     = "image.tar"
	maxArchive     = 1 << 30
)

var (
	ErrBuildLimit    = errors.New("isolated build limit exceeded")
	ErrBuild         = errors.New("isolated BuildKit build failed")
	ErrBeforeSession = errors.New("build stopped before it created a session")
	ErrInput         = errors.New("invalid approved build input")
	ErrCleanup       = errors.New("isolated builder cleanup failed")
	containerID      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	safeMount        = regexp.MustCompile(`^[^,"\x00-\x1f\x7f]+$`)
	validPrefix      = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}-$`)
)

type Config struct {
	IsolationStatus func(held bool, cause error)
	DockerPath      string
	SocketPath      string
	ArtifactDir     string
	ResourcePrefix  string
	// Managed requires continuous event coverage and startup recovery before admission.
	Managed    bool
	CacheMaxMB uint32 // Reclaimable cache budget per scope. Zero selects the default.
	Egress     EgressConfig
}

type argvRunner interface {
	Run(context.Context, []byte, ...string) (execargv.Result, error)
}

type runDocker func(context.Context, []byte, ...string) (execargv.Result, error)

func (run runDocker) Run(ctx context.Context, stdin []byte, args ...string) (execargv.Result, error) {
	return run(ctx, stdin, args...)
}

type Builder struct {
	docker      argvRunner
	host        string
	artifactDir string
	prefix      string
	cacheMaxMB  uint32
	timeout     time.Duration
	outputMax   int64
	memoryLimit string
	dns, filter string
	egress      EgressConfig
	socketPath  string
	managed     bool
	diskCheck   func(string, uint64) error
	imageExists func(context.Context, string) error
	status      func(bool, error)
	slot        chan struct{}
	isolation   isolationState
}

type Request struct {
	// The caller must independently verify the approved commit and stage an
	// immutable, credential-free context on a dedicated builder node.
	ContextDir string
	Dockerfile string
	Platform   string
	CacheScope CacheScope
	Target     string
	Arguments  map[string]string
	Trusted    bool
	Secrets    map[string]secretvalue.Value
}

type Artifact struct {
	Digest runtime.Digest
	Path   string
}

func New(config Config) (*Builder, error) {
	if config.ResourcePrefix == "" {
		config.ResourcePrefix = resourcePrefix
	}
	if !validPrefix.MatchString(config.ResourcePrefix) {
		return nil, ErrInput
	}
	if config.CacheMaxMB == 0 {
		config.CacheMaxMB = defaultCacheMaxMB
	}
	dir, err := directory(config.ArtifactDir)
	if err != nil || !filepath.IsAbs(config.SocketPath) || filepath.Clean(config.SocketPath) != config.SocketPath ||
		!safeMount.MatchString(config.SocketPath) {
		return nil, ErrInput
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		return nil, ErrInput
	}
	filter, err := config.Egress.rules()
	if err != nil {
		return nil, err
	}
	host := "--host=unix://" + config.SocketPath
	docker, err := execargv.Approve(execargv.Policy{
		Path: config.DockerPath, Directory: dir, Timeout: buildTimeout, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool {
			return len(args) >= 5 && args[0] == host && args[1] == "--config" && (args[3] == "container" || args[3] == "network")
		},
	})
	if err != nil {
		return nil, err
	}
	egress := config.Egress
	egress.Protected = slices.Clone(egress.Protected)
	egress.PrivateRegistries = slices.Clone(egress.PrivateRegistries)
	return &Builder{docker: runDocker(docker.RunWithOutput), host: host, artifactDir: dir, dns: egress.DNS.String(), filter: filter,
		egress: egress, socketPath: config.SocketPath, managed: config.Managed, diskCheck: requireDisk, imageExists: inspectImage(config.SocketPath), status: config.IsolationStatus, prefix: config.ResourcePrefix, cacheMaxMB: config.CacheMaxMB, slot: make(chan struct{}, 1),
		timeout: buildTimeout, outputMax: maxArchive, memoryLimit: "2g",
		isolation: isolationState{reload: make(chan struct{}, 1)}}, nil
}

// ResourcePrefix names the Docker resources and host files of this builder instance.
func (builder *Builder) ResourcePrefix() string { return builder.prefix }

func (builder *Builder) Build(ctx context.Context, request Request) (Artifact, error) {
	if !request.Trusted {
		return Artifact{}, ErrInput
	}
	contextDir, err := directory(request.ContextDir)
	if err != nil || pathsOverlap(contextDir, builder.artifactDir) {
		return Artifact{}, ErrInput
	}
	options, err := request.frontendOptions(contextDir)
	if err != nil {
		return Artifact{}, err
	}
	volume, err := request.CacheScope.volume(builder.prefix, request.Platform)
	if err != nil {
		return Artifact{}, err
	}
	if err := builder.takeSlot(ctx); err != nil {
		return Artifact{}, errors.Join(ErrBeforeSession, err)
	}
	defer func() { <-builder.slot }()
	if err := builder.checkAdmission(); err != nil {
		return Artifact{}, err
	}
	if builder.managed {
		var release func()
		ctx, release = builder.managedBuildContext(ctx)
		defer release()
	}
	artifact, err := builder.build(ctx, request, contextDir, volume, options)
	if errors.Is(err, ErrCleanup) && builder.managed {
		builder.isolation.recovered = false
		return Artifact{}, builder.holdIsolation(err)
	}
	if errors.Is(context.Cause(ctx), ErrIsolationHeld) {
		if artifact.Path != "" {
			err = errors.Join(err, os.Remove(artifact.Path))
		}
		return Artifact{}, builder.holdIsolation(errors.Join(ErrBuildInterrupted, err))
	}
	return artifact, err
}

func (builder *Builder) build(ctx context.Context, request Request, contextDir, volume string, options []string) (artifact Artifact, resultErr error) {
	var session buildSession
	defer func() {
		if resultErr != nil && !session.networkCreated {
			resultErr = errors.Join(ErrBeforeSession, resultErr)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, builder.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Artifact{}, err
	}
	stage, err := os.MkdirTemp(builder.artifactDir, ".build-")
	if err != nil {
		return Artifact{}, err
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			resultErr = errors.Join(resultErr, ErrCleanup, err)
			if artifact.Path != "" {
				resultErr = errors.Join(resultErr, os.Remove(artifact.Path))
				artifact = Artifact{}
			}
		}
	}()
	name := builder.prefix + strings.ToLower(rand.Text())
	session = buildSession{builder: builder, stage: stage, name: name, cacheVolume: volume}

	secrets, ids, err := packSecrets(request.Secrets)
	if err != nil {
		return Artifact{}, err
	}
	defer clear(secrets)
	session.redactor = buildRedactor(request.Secrets)

	if err := session.run(ctx, contextDir, secrets, ids, options); err != nil {
		if errors.Is(err, ErrIsolationHeld) {
			return Artifact{}, builder.holdIsolation(errors.Join(ErrBuildInterrupted, err))
		}
		return Artifact{}, err
	}
	if builder.isolation.missingEvents.Load() {
		return Artifact{}, builder.holdIsolation(ErrBuildInterrupted)
	}
	export := filepath.Join(stage, "export")
	digest, err := archiveDigest(ctx, export, builder.outputMax)
	if err != nil {
		return Artifact{}, err
	}
	if err := ctx.Err(); err != nil {
		return Artifact{}, err
	}
	if builder.isolation.missingEvents.Load() {
		return Artifact{}, builder.holdIsolation(ErrBuildInterrupted)
	}
	destination := filepath.Join(builder.artifactDir, name+".oci.tar")
	if err := os.Link(filepath.Join(export, outputName), destination); err != nil {
		return Artifact{}, err
	}
	return Artifact{Path: destination, Digest: digest}, nil
}

type buildSession struct {
	builder             *Builder
	stage, name         string
	cacheVolume         string
	redactor            redact.Redactor
	oomBaseline         *uint64
	hostFilterAttempted bool
	networkCreated      bool
}

func (session *buildSession) run(ctx context.Context, contextDir string, secrets []byte, ids, options []string) (resultErr error) {
	export := filepath.Join(session.stage, "export")
	if err := os.Mkdir(export, 0o700); err != nil {
		return err
	}
	// The bind mount exposes only this directory to the container's uid 1000.
	if err := os.Chmod(export, 0o733); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(session.stage, "docker-config"), 0o700); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		resultErr = errors.Join(resultErr, session.removeNamed(cleanup, session.name), session.removeNetwork(cleanup))
		if session.hostFilterAttempted {
			resultErr = errors.Join(resultErr, session.removeHostFilter(cleanup))
		}
	}()

	create, stop := context.WithTimeout(ctx, commandTimeout)
	networkStarted := time.Now()
	filter, err := session.startNetwork(create)
	if err != nil {
		stop()
		return errors.Join(ErrBuildInterrupted, ErrIsolationHeld, sessionError(fmt.Sprintf("network setup after %s, create timeout %s",
			time.Since(networkStarted).Round(time.Millisecond), commandTimeout), err))
	}
	args := append([]string{"create", "--name", session.name, "--label", "codename.build=" + session.name,
		"--pull=never", "--network=container:" + session.name + "-net", "--cap-drop=NET_RAW"}, rootlessArgs...)
	_, err = session.docker(create, nil, append(args, "--log-driver=none",
		"--memory="+session.builder.memoryLimit, "--cpus=2", "--pids-limit=512", fmt.Sprintf("--ulimit=fsize=%d:%d", session.builder.outputMax, session.builder.outputMax),
		"--mount", "type=bind,src="+contextDir+",dst=/context,readonly,bind-recursive=disabled",
		"--mount", "type=bind,src="+export+",dst=/output,bind-recursive=disabled",
		"--mount", "type=volume,src="+session.cacheVolume+",dst="+cacheRoot,
		"--tmpfs", mountDir+":rw,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=2m",
		"--entrypoint=rootlesskit", Image, "buildkitd", "--root="+cacheRoot, "--oci-worker-snapshotter=native", "--oci-worker-net=host",
		"--oci-worker-gc", fmt.Sprintf("--oci-worker-gc-keepstorage=0,0,%d", session.builder.cacheMaxMB))...)
	stop()
	if err != nil {
		return errors.Join(ErrBuildInterrupted, sessionError("create", err))
	}
	if _, err := session.docker(ctx, nil, "start", session.name); err != nil {
		return errors.Join(ErrBuildInterrupted, sessionError("start", err))
	}
	if err := session.ready(ctx); err != nil {
		return errors.Join(ErrBuildInterrupted, sessionError("readiness", err))
	}
	if err := session.checkRunningIsolation(ctx, filter); err != nil {
		return err
	}
	if err := session.pruneCache(ctx); err != nil {
		if err := session.recoverCache(ctx, filter, err); err != nil {
			return err
		}
	}
	return session.solve(ctx, filter, secrets, ids, options)
}

func (session buildSession) solve(ctx context.Context, filter networkFilters, secrets []byte, ids, options []string) error {
	if len(secrets) > 0 {
		if _, err := session.docker(ctx, secrets, "exec", "-i", session.name, "/bin/tar", "-xf", "-", "-C", mountDir); err != nil {
			return errors.Join(ErrBuildInterrupted, sessionError("secret mount", err))
		}
		clear(secrets)
	}
	// The pinned frontend treats cmdline as already resolved and skips syntax forwarding.
	args := []string{"exec", session.name, "buildctl", "build", "--progress=quiet", "--frontend=dockerfile.v0",
		"--opt=cmdline=",
		"--local=context=/context", "--local=dockerfile=/context", "--output=type=oci,dest=/output/" + outputName}
	args = append(args, options...)
	for _, id := range ids {
		args = append(args, "--secret=id="+id+",src="+mountDir+"/"+id)
	}
	if oom, err := session.oomKills(ctx); err == nil {
		session.oomBaseline = &oom
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := session.export(ctx, filter, args); err != nil {
		return err
	}
	if err := session.pruneCache(ctx); err != nil {
		return err
	}
	stop, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if _, err := session.docker(stop, nil, "stop", "--time=10", session.name); err != nil {
		return errors.Join(ErrBuildInterrupted, sessionError("stop", err))
	}
	return nil
}

func (session buildSession) docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	return session.command(ctx, stdin, append([]string{"container"}, args...)...)
}

func (session buildSession) command(ctx context.Context, stdin []byte, args ...string) (string, error) {
	argv := []string{session.builder.host, "--config", filepath.Join(session.stage, "docker-config")}
	result, err := session.builder.docker.Run(ctx, stdin, append(argv, args...)...)
	if err != nil {
		err = session.diagnose(args, result.Stderr, err)
	}
	return strings.TrimSpace(string(result.Stdout)), err
}

func (session buildSession) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := session.docker(ctx, nil, "exec", session.name, "buildctl", "debug", "workers"); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (session buildSession) removeNamed(ctx context.Context, name string) error {
	id, err := session.docker(ctx, nil, "ls", "--all", "--no-trunc", "--filter", "name=^/"+name+"$",
		"--filter", "label=codename.build="+session.name, "--format={{.ID}}")
	if err != nil {
		return errors.Join(ErrCleanup, err)
	}
	if id == "" {
		return nil
	}
	if !containerID.MatchString(id) {
		return ErrCleanup
	}
	if _, err := session.docker(ctx, nil, "rm", "--force", "--volumes", id); err != nil {
		return errors.Join(ErrCleanup, err)
	}
	return nil
}

func sessionError(phase string, err error) error {
	return fmt.Errorf("%w (%s): %w", ErrBuild, phase, err)
}

func directory(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrInput
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !safeMount.MatchString(resolved) {
		return "", ErrInput
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", ErrInput
	}
	return resolved, nil
}

func pathsOverlap(a, b string) bool {
	return filepath.IsLocal(relative(a, b)) || filepath.IsLocal(relative(b, a))
}

func relative(base, path string) string {
	rel, _ := filepath.Rel(base, path)
	return rel
}

func blobPath(digest runtime.Digest) string {
	return "blobs/sha256/" + hex.EncodeToString(digest[:])
}
