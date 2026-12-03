package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

// Platforms verifies the pinned manifest and reports the supported Linux architectures it advertises.
func (client *Client) Platforms(ctx context.Context, digest work.Digest, credential secretvalue.Value) ([]string, error) {
	ref := digestText(digest)
	_, manifest, err := client.readManifest(ctx, ref, ref, credential)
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
		if value := child.Platform.supported(); value != "" && validDigest(child.Digest) && !slices.Contains(platforms, value) {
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
	if !validDigest(digest) {
		return "", ErrManifest
	}
	address := strings.TrimSuffix(client.scope, "/manifests") + "/blobs/" + digest
	config, err := client.sendRequest(ctx, "GET", address, "application/octet-stream, application/vnd.oci.image.config.v1+json", credential)
	if err != nil {
		return "", err
	}
	if config.status != 200 || len(config.body) > 1<<20 || digestText(sha256.Sum256(config.body)) != digest {
		return "", ErrManifest
	}
	var platform imagePlatform
	if json.Unmarshal(config.body, &platform) != nil {
		return "", ErrManifest
	}
	return platform.supported(), nil
}
