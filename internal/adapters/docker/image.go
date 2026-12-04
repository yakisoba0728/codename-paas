package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/client"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func (e *Executor) resolveImage(ctx context.Context, ref string) (string, error) {
	return e.resolveImageWith(ctx, ref, func() error { return e.pullImage(ctx, ref, client.ImagePullOptions{}) })
}

func (e *Executor) resolveImageWithCredential(ctx context.Context, ref string, authenticated bool, credential secretvalue.Value) (string, error) {
	if !authenticated {
		return e.resolveImage(ctx, ref)
	}
	if err := credential.Reveal(func(raw []byte) error {
		_, err := validate.ParseRegistryCredential(raw)
		return err
	}); err != nil {
		return "", errcode.RUN002
	}
	return e.resolveImageWith(ctx, ref, func() error { return e.loadRegistryImage(ctx, ref, credential) })
}

func (e *Executor) resolveImageWith(ctx context.Context, ref string, fetch func() error) (string, error) {
	image, err := e.engine.ImageInspect(ctx, ref)
	if err != nil && ctx.Err() == nil {
		if err := fetch(); err != nil {
			return "", err
		}
		image, err = e.engine.ImageInspect(ctx, ref)
	}
	if err != nil {
		return "", unknown(ctx)
	}
	if image.ID == "" || !matchesImageDigest(image.RepoDigests, ref) ||
		image.Os != "linux" || image.Config == nil || len(image.Config.Volumes) != 0 {
		return "", policy()
	}
	return image.ID, nil
}
func (e *Executor) pullImage(ctx context.Context, ref string, options client.ImagePullOptions) error {
	stream, err := e.engine.ImagePull(ctx, ref, options)
	if err == nil {
		err = stream.Wait(ctx)
	}
	if err == nil {
		return nil
	}
	var detail *jsonstream.Error
	if ctx.Err() == nil && errors.As(err, &detail) {
		switch detail.Code {
		case 401:
			return errcode.AUTH001
		case 403:
			return errcode.AUTH002
		case 404:
			return errcode.RES001
		}
	}
	return unknown(ctx)
}

func (e *Executor) loadRegistryImage(ctx context.Context, ref string, credential secretvalue.Value) error {
	if e.registryArchive == nil {
		return errcode.RUN002
	}
	archive, err := os.CreateTemp(e.stateDir, "registry-image-*")
	if err != nil {
		return errcode.RUN002
	}
	defer func() { _ = archive.Close() }()
	// Keep only an open descriptor so interruption cannot strand image data on disk.
	if err := os.Remove(archive.Name()); err != nil {
		return errcode.RUN002
	}
	if err := e.registryArchive(ctx, archive, ref, credential); err != nil {
		return errcode.RUN002
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return errcode.RUN002
	}
	loaded, err := e.engine.ImageLoad(ctx, archive, client.ImageLoadWithQuiet(true),
		client.ImageLoadWithPlatforms(ocispec.Platform{OS: "linux", Architecture: goruntime.GOARCH}))
	if err != nil {
		return errcode.RUN002
	}
	if err := errors.Join(readImageLoadProgress(loaded), loaded.Close()); err != nil {
		return errcode.RUN002
	}
	return nil
}

func readImageLoadProgress(body io.Reader) error {
	limit := &io.LimitedReader{R: body, N: 1 << 20}
	decoder := json.NewDecoder(limit)
	for {
		var frame struct {
			jsonstream.Message
			LegacyError string `json:"error"`
		}
		err := decoder.Decode(&frame)
		if errors.Is(err, io.EOF) && limit.N > 0 {
			return nil
		}
		if err != nil || frame.Error != nil || frame.LegacyError != "" {
			return errcode.RUN002
		}
	}
}

func matchesImageDigest(digests []string, ref string) bool {
	return slices.Contains(digests, ref) || (strings.HasPrefix(ref, "docker.io/") &&
		(slices.Contains(digests, strings.TrimPrefix(ref, "docker.io/")) ||
			(strings.HasPrefix(ref, "docker.io/library/") && slices.Contains(digests, strings.TrimPrefix(ref, "docker.io/library/")))))
}
