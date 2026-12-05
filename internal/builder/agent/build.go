package agent

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/ociregistry"
)

type Build struct {
	RepositoryID      int64
	Branch            string
	Commit, Context   string
	Request           buildkit.Request
	Repository        string
	SourceToken, Push secretvalue.Value
}

type buildSource interface {
	CheckoutWithReadToken(ctx context.Context, repositoryID int64, branch string, token secretvalue.Value, commit, subdir, destination string) error
}

type buildHost interface {
	Build(context.Context, buildkit.Request) (buildkit.Artifact, error)
	ResourcePrefix() string
}

func (b Build) Run(ctx context.Context, githubClient buildSource, host buildHost, send outboundRequest) (digest work.Digest, resultErr error) {
	target, err := url.Parse(b.Repository)
	if err != nil || target.Scheme != "https" || target.User != nil || target.RawQuery != "" ||
		target.Fragment != "" || target.EscapedPath() != target.Path {
		return work.Digest{}, buildkit.ErrInput
	}
	registryClient, err := ociregistry.New(target.Scheme+"://"+target.Host, strings.TrimPrefix(target.Path, "/"), send)
	if err != nil {
		return work.Digest{}, buildkit.ErrInput
	}
	// The name carries the builder's resource prefix so that startup recovery
	// can remove a checkout that a stopped process left behind.
	root, err := os.MkdirTemp("", checkoutPattern+host.ResourcePrefix())
	if err != nil {
		return work.Digest{}, err
	}
	defer func() {
		if err := os.RemoveAll(root); err != nil {
			resultErr = errors.Join(resultErr, buildkit.ErrCleanup, err)
		}
	}()
	b.Request.ContextDir = filepath.Join(root, "context")
	if err := os.Mkdir(b.Request.ContextDir, 0o755); err != nil {
		return work.Digest{}, err
	}
	if err := githubClient.CheckoutWithReadToken(ctx, b.RepositoryID, b.Branch, b.SourceToken, b.Commit, b.Context, b.Request.ContextDir); err != nil {
		return work.Digest{}, buildStageError(ctx, "checkout source", err)
	}
	artifact, err := host.Build(ctx, b.Request)
	if err != nil {
		return work.Digest{}, err
	}
	defer func() {
		if err := os.Remove(artifact.Path); err != nil {
			resultErr = errors.Join(resultErr, buildkit.ErrCleanup, err)
		}
	}()
	digest, err = publishBuild(ctx, registryClient, artifact, b.Push)
	if err != nil {
		return work.Digest{}, buildStageError(ctx, "publish OCI export", err)
	}
	return digest, nil
}

func buildStageError(ctx context.Context, stage string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New(stage + ": " + err.Error())
}

type outboundRequest = func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error)

func publishBuild(ctx context.Context, client *ociregistry.Client, artifact buildkit.Artifact, push secretvalue.Value) (work.Digest, error) {
	digest := work.Digest(artifact.Digest)
	err := artifact.WithOCI(ctx, func(manifest []byte, open func(runtime.Digest, int64) (io.Reader, error)) error {
		image, err := client.PublishOCI(ctx, digest, manifest, func(digest work.Digest, size int64) (io.Reader, error) {
			return open(runtime.Digest(digest), size)
		}, push)
		if err == nil && ("https://"+image.Repository != client.Repository() || image.Digest != digest) {
			return buildkit.ErrArchive
		}
		return err
	})
	return digest, err
}
