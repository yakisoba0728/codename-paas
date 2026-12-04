package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
)

func (e *Executor) resolveImage(ctx context.Context, ref string) (string, error) {
	return e.resolveImageWithOptions(ctx, ref, client.ImagePullOptions{})
}

func (e *Executor) resolveImageWithCredential(ctx context.Context, ref string, authenticated bool, credential secretvalue.Value) (string, error) {
	if !authenticated {
		return e.resolveImage(ctx, ref)
	}
	host, _, separated := strings.Cut(ref, "/")
	if !separated || host == "" {
		return "", errcode.RUN002
	}
	var imageID string
	err := credential.Reveal(func(raw []byte) error {
		// RegistryToken uses Moby's direct bearer path and disables token exchange.
		if !validate.RegistryBearer(raw) {
			return errcode.RUN002
		}
		auth, err := json.Marshal(registry.AuthConfig{ServerAddress: "https://" + host, RegistryToken: string(raw)})
		if err != nil {
			return errcode.RUN002
		}
		defer clear(auth)
		imageID, err = e.resolveImageWithOptions(ctx, ref, client.ImagePullOptions{RegistryAuth: base64.URLEncoding.EncodeToString(auth)})
		return err
	})
	if errors.Is(err, secretvalue.ErrUnavailable) {
		return "", errcode.RUN002
	}
	return imageID, err
}

func (e *Executor) resolveImageWithOptions(ctx context.Context, ref string, options client.ImagePullOptions) (string, error) {
	image, err := e.engine.ImageInspect(ctx, ref)
	if err != nil && ctx.Err() == nil {
		if err := e.pullImage(ctx, ref, options); err != nil {
			if options.RegistryAuth != "" {
				return "", errcode.RUN002
			}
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

func matchesImageDigest(digests []string, ref string) bool {
	return slices.Contains(digests, ref) || (strings.HasPrefix(ref, "docker.io/") &&
		(slices.Contains(digests, strings.TrimPrefix(ref, "docker.io/")) ||
			(strings.HasPrefix(ref, "docker.io/library/") && slices.Contains(digests, strings.TrimPrefix(ref, "docker.io/library/")))))
}
