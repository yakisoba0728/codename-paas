package registry

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress/ociregistry"
)

// Platforms verifies the pinned manifest and reports the supported Linux architectures it advertises.
func (client *Client) Platforms(ctx context.Context, digest work.Digest, credential secretvalue.Value) ([]string, error) {
	manifest, err := client.ReadPinnedManifest(ctx, digest, credential)
	if err != nil {
		return nil, err
	}
	var descriptor struct {
		Config    *struct{ Digest string } `json:"config"`
		Manifests []struct {
			Digest   string
			Platform imagePlatform
		}
	}
	if json.Unmarshal(manifest, &descriptor) != nil {
		return nil, ErrManifest
	}
	platforms := make([]string, 0, 2)
	for _, child := range descriptor.Manifests {
		if value := child.Platform.supported(); value != "" && ociregistry.ValidDigest(child.Digest) && !slices.Contains(platforms, value) {
			platforms = append(platforms, value)
		}
	}
	if descriptor.Config != nil && len(descriptor.Manifests) == 0 {
		value, err := client.configPlatform(ctx, descriptor.Config.Digest, credential)
		if err != nil {
			return nil, err
		}
		if value != "" {
			platforms = append(platforms, value)
		}
	}
	if len(platforms) == 0 {
		return nil, ErrManifest
	}
	slices.Sort(platforms)
	return platforms, nil
}

type imagePlatform struct {
	OS, Architecture string
}

func (p imagePlatform) supported() string {
	if p.OS != "linux" || (p.Architecture != "amd64" && p.Architecture != "arm64") {
		return ""
	}
	return p.OS + "/" + p.Architecture
}

func (client *Client) configPlatform(ctx context.Context, digest string, credential secretvalue.Value) (string, error) {
	config, err := client.ReadConfig(ctx, digest, credential)
	if err != nil {
		return "", err
	}
	var platform imagePlatform
	if json.Unmarshal(config, &platform) != nil {
		return "", ErrManifest
	}
	return platform.supported(), nil
}
