package docker

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/client"
)

func (e *Executor) resolveImage(ctx context.Context, ref string) (string, error) {
	image, err := e.engine.ImageInspect(ctx, ref)
	if err != nil && ctx.Err() == nil {
		if err := e.pullImage(ctx, ref); err != nil {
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

func (e *Executor) pullImage(ctx context.Context, ref string) error {
	stream, err := e.engine.ImagePull(ctx, ref, client.ImagePullOptions{})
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
