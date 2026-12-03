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
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	Image = "docker.io/moby/buildkit:v0.35.1-rootless@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be"

	resourcePrefix = "cn-r4a-"
	buildTimeout   = 20 * time.Minute
	commandTimeout = 30 * time.Second
	secretDir      = "/run/codename-secrets"
	outputName     = "image.tar"
	maxArchive     = 1 << 30
)

var (
	ErrBuild    = errors.New("isolated BuildKit build failed")
	ErrInput    = errors.New("invalid approved build input")
	ErrCleanup  = errors.New("isolated builder cleanup failed")
	containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
	safeMount   = regexp.MustCompile(`^[^,"\x00-\x1f\x7f]+$`)
)

type Config struct {
	DockerPath  string
	SocketPath  string
	ArtifactDir string
}

type argvRunner interface {
	Run(context.Context, []byte, ...string) (execargv.Result, error)
}

type Builder struct {
	docker      argvRunner
	host        string
	artifactDir string
	slot        chan struct{}
}

type Request struct {
	// The caller must independently verify the approved commit and stage an
	// immutable, credential-free context on a dedicated builder node.
	ContextDir string
	Trusted    bool
	Secrets    map[string]secretvalue.Value
}

type Artifact struct {
	Digest runtime.Digest
	Path   string
}

func New(config Config) (*Builder, error) {
	dir, err := directory(config.ArtifactDir)
	if err != nil || !filepath.IsAbs(config.SocketPath) || filepath.Clean(config.SocketPath) != config.SocketPath ||
		!safeMount.MatchString(config.SocketPath) {
		return nil, ErrInput
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		return nil, ErrInput
	}
	host := "--host=unix://" + config.SocketPath
	docker, err := execargv.Approve(execargv.Policy{
		Path: config.DockerPath, Directory: dir, Timeout: buildTimeout, MaxOutput: 1 << 20,
		AllowArgs: func(args []string) bool {
			return len(args) >= 5 && args[0] == host && args[1] == "--config" && args[3] == "container"
		},
	})
	if err != nil {
		return nil, err
	}
	return &Builder{docker: docker, host: host, artifactDir: dir, slot: make(chan struct{}, 1)}, nil
}

func (builder *Builder) Build(ctx context.Context, request Request) (artifact Artifact, resultErr error) {
	if !request.Trusted {
		return Artifact{}, ErrInput
	}
	contextDir, err := directory(request.ContextDir)
	if err != nil || pathsOverlap(contextDir, builder.artifactDir) {
		return Artifact{}, ErrInput
	}
	dockerfile, err := os.Lstat(filepath.Join(contextDir, "Dockerfile"))
	if err != nil || !dockerfile.Mode().IsRegular() {
		return Artifact{}, ErrInput
	}
	select {
	case builder.slot <- struct{}{}:
	case <-ctx.Done():
		return Artifact{}, ctx.Err()
	}
	defer func() { <-builder.slot }()

	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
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
	name := resourcePrefix + strings.ToLower(rand.Text())
	session := buildSession{builder: builder, stage: stage, name: name}

	secrets, ids, err := packSecrets(request.Secrets)
	if err != nil {
		return Artifact{}, err
	}
	defer clear(secrets)

	if err := session.run(ctx, contextDir, secrets, ids); err != nil {
		return Artifact{}, err
	}
	export := filepath.Join(stage, "export")
	digest, err := archiveDigest(ctx, export)
	if err != nil {
		return Artifact{}, err
	}
	if err := ctx.Err(); err != nil {
		return Artifact{}, err
	}
	destination := filepath.Join(builder.artifactDir, name+".oci.tar")
	if err := os.Link(filepath.Join(export, outputName), destination); err != nil {
		return Artifact{}, err
	}
	return Artifact{Path: destination, Digest: digest}, nil
}

type buildSession struct {
	builder     *Builder
	stage, name string
}

func (session buildSession) run(ctx context.Context, contextDir string, secrets []byte, ids []string) (resultErr error) {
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
		resultErr = errors.Join(resultErr, session.remove(cleanup))
	}()

	create, stop := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	_, err := session.docker(create, nil, "create",
		"--name", session.name, "--label", "codename.build="+session.name,
		"--pull=never", "--network=none", "--user=1000:1000", "--init", "--log-driver=none",
		"--memory=2g", "--cpus=2", "--pids-limit=512", fmt.Sprintf("--ulimit=fsize=%d:%d", maxArchive, maxArchive),
		"--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined", "--security-opt=systempaths=unconfined",
		"--mount", "type=bind,src="+contextDir+",dst=/context,readonly,bind-recursive=disabled",
		"--mount", "type=bind,src="+export+",dst=/output,bind-recursive=disabled",
		"--tmpfs", secretDir+":rw,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=2m",
		"--entrypoint=rootlesskit", Image, "buildkitd", "--oci-worker-snapshotter=native")
	stop()
	if err != nil {
		return sessionError("create", err)
	}
	if _, err := session.docker(ctx, nil, "start", session.name); err != nil {
		return sessionError("start", err)
	}
	if err := session.ready(ctx); err != nil {
		return sessionError("readiness", err)
	}
	if len(secrets) > 0 {
		if _, err := session.docker(ctx, secrets, "exec", "-i", session.name, "/bin/tar", "-xf", "-", "-C", secretDir); err != nil {
			return sessionError("secret mount", err)
		}
		clear(secrets)
	}
	// The pinned frontend treats cmdline as already resolved and skips syntax forwarding.
	args := []string{"exec", session.name, "buildctl", "build", "--progress=quiet", "--frontend=dockerfile.v0",
		"--opt=force-network-mode=none", "--opt=cmdline=",
		"--local=context=/context", "--local=dockerfile=/context", "--output=type=oci,dest=/output/" + outputName}
	for _, id := range ids {
		args = append(args, "--secret=id="+id+",src="+secretDir+"/"+id)
	}
	if _, err := session.docker(ctx, nil, args...); err != nil {
		return sessionError("export", err)
	}
	return nil
}

func (session buildSession) docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	argv := []string{session.builder.host, "--config", filepath.Join(session.stage, "docker-config"), "container"}
	result, err := session.builder.docker.Run(ctx, stdin, append(argv, args...)...)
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

func (session buildSession) remove(ctx context.Context) error {
	id, err := session.docker(ctx, nil, "ls", "--all", "--no-trunc", "--filter", "name=^/"+session.name+"$",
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
