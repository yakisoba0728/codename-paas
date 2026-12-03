package builder

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// GitBuild binds a dedicated BuildKit host. Report publishes the result through
// the independent builder receipt path and returns its verified evidence ID.
type GitBuild struct {
	Host     ports.BuildMember
	Platform string
	Client   *github.Client
	Builder  *buildkit.Builder
	AppJWT   func(context.Context, ports.SupplyJob) (secretvalue.Value, error)
	Secrets  func(context.Context, ports.SupplyJob) (map[string]secretvalue.Value, error)
	Publish  func(context.Context, ports.SupplyJob, buildkit.Artifact) (registry.PinnedImage, error)
	Report   func(context.Context, ports.SupplyJob, ports.BuildMember, registry.PinnedImage) (work.ID, error)
}

func (b GitBuild) Execute(ctx context.Context, job ports.SupplyJob) (evidence work.ID, resultErr error) {
	git := job.Source.Git
	if git == nil || b.Client == nil || b.Builder == nil || b.AppJWT == nil || b.Publish == nil || b.Report == nil ||
		job.Ref.Organization != job.Scope.OrganizationID || !slices.Contains(git.Builders, b.Host) || b.Platform != git.Platform ||
		(git.Build.Strategy != "" && git.Build.Strategy != "dockerfile") {
		return work.ID{}, errcode.WORK001
	}
	if err := b.Builder.CheckAdmission(ctx); err != nil {
		return work.ID{}, err
	}
	root, err := os.MkdirTemp("", "cn-build-context-")
	if err != nil {
		return work.ID{}, err
	}
	defer func() {
		if err := os.RemoveAll(root); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	dir := filepath.Join(root, "context")
	if err := os.Mkdir(dir, 0o755); err != nil {
		return work.ID{}, err
	}
	if err := b.checkout(ctx, job, dir); err != nil {
		return work.ID{}, err
	}
	secrets, err := b.buildSecrets(ctx, job)
	defer destroyBuildSecrets(secrets)
	if err != nil {
		return work.ID{}, err
	}
	artifact, err := b.Builder.Build(ctx, buildkit.Request{
		Trusted: true, ContextDir: dir, Dockerfile: git.Build.Dockerfile, Platform: git.Platform,
		CacheScope: buildkit.CacheScope{Installation: job.Scope.InstallationID, Organization: job.Scope.OrganizationID,
			Project: job.Scope.ProjectID, Environment: job.Scope.EnvironmentID, TrustGeneration: job.Ref.TrustGeneration},
		Target: git.Build.Target, Arguments: git.Build.Args, Secrets: secrets,
	})
	if err != nil {
		return work.ID{}, err
	}
	defer func() {
		if err := os.Remove(artifact.Path); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	image, err := b.Publish(ctx, job, artifact)
	if err != nil {
		return work.ID{}, err
	}
	if image.Digest != work.Digest(artifact.Digest) || "https://"+image.Repository != job.Source.Repository {
		return work.ID{}, errcode.WORK001
	}
	return b.Report(ctx, job, b.Host, image)
}

func (b GitBuild) checkout(ctx context.Context, job ports.SupplyJob, destination string) error {
	git := job.Source.Git
	branch, ok := strings.CutPrefix(string(git.Revision.Ref), "refs/heads/")
	if !ok {
		return errcode.WORK001
	}
	jwt, err := b.AppJWT(ctx, job)
	if err != nil {
		return err
	}
	defer jwt.Destroy()
	return b.Client.Checkout(ctx, github.Source{InstallationID: git.Installation, RepositoryID: git.Repository, Branch: branch},
		jwt, git.Revision.Commit, git.Build.Context, destination)
}

func (b GitBuild) buildSecrets(ctx context.Context, job ports.SupplyJob) (map[string]secretvalue.Value, error) {
	approved := make(map[string]bool)
	for _, secret := range job.Source.Secrets {
		if secret.Binding.Purpose == "build" {
			approved[secret.Name] = true
		}
	}
	if len(approved) != len(job.Source.Git.Build.Secrets) {
		return nil, errcode.WORK001
	}
	if len(approved) == 0 {
		return nil, nil
	}
	if b.Secrets == nil {
		return nil, errcode.WORK001
	}
	secrets, err := b.Secrets(ctx, job)
	if err != nil {
		return secrets, err
	}
	if len(secrets) != len(approved) {
		return secrets, errcode.WORK001
	}
	for name := range secrets {
		if !approved[name] {
			return secrets, errcode.WORK001
		}
	}
	return secrets, nil
}

func destroyBuildSecrets(secrets map[string]secretvalue.Value) {
	for _, value := range secrets {
		value.Destroy()
	}
}

// PublishBuildArchive uploads a validated BuildKit result with the push
// credential selected for the approved registry account.
func PublishBuildArchive(client *registry.Client, credential func(context.Context, ports.SupplyJob) (secretvalue.Value, error)) func(context.Context, ports.SupplyJob, buildkit.Artifact) (registry.PinnedImage, error) {
	return func(ctx context.Context, job ports.SupplyJob, artifact buildkit.Artifact) (registry.PinnedImage, error) {
		if client == nil || client.Repository() != job.Source.Repository || credential == nil {
			return registry.PinnedImage{}, errcode.WORK001
		}
		push, err := credential(ctx, job)
		if err != nil {
			return registry.PinnedImage{}, err
		}
		defer push.Destroy()
		var image registry.PinnedImage
		err = artifact.WithOCI(ctx, func(manifest []byte, open func(runtime.Digest, int64) (io.Reader, error)) error {
			var err error
			image, err = client.PublishOCI(ctx, work.Digest(artifact.Digest), manifest, func(digest ports.Digest, size int64) (io.Reader, error) {
				return open(runtime.Digest(digest), size)
			}, push)
			return err
		})
		return image, err
	}
}
