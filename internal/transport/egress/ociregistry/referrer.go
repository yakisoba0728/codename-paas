package ociregistry

import (
	"context"
	"encoding/json"
	"mime"
	"strings"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

// ReadReferrerManifest finds a single artifact of the requested type and verifies its bytes by digest.
func (client *Client) ReadReferrerManifest(ctx context.Context, subject work.Digest, artifactType string, credential secretvalue.Value) ([]byte, error) {
	if client == nil || client.send == nil || subject == (work.Digest{}) || artifactType == "" {
		return nil, ErrReference
	}
	result, err := client.referrerIndex(ctx, subject, credential)
	if err != nil {
		return nil, err
	}
	if result.status == 404 {
		return nil, ErrNotFound
	}
	contentType := result.header["Content-Type"]
	if len(contentType) != 1 {
		return nil, ErrManifest
	}
	mediaType, _, err := mime.ParseMediaType(contentType[0])
	var index struct {
		SchemaVersion int
		MediaType     string
		Manifests     []struct {
			ArtifactType string
			MediaType    string
			Digest       string
			Size         int64
		}
	}
	if result.status != 200 || err != nil || mediaType != ociIndex || len(result.body) > 1<<20 ||
		len(result.header["Link"]) != 0 || json.Unmarshal(result.body, &index) != nil ||
		index.SchemaVersion != 2 || index.MediaType != ociIndex || len(index.Manifests) > 128 {
		return nil, ErrManifest
	}
	var ref string
	var size int64
	for _, candidate := range index.Manifests {
		if candidate.ArtifactType != artifactType {
			continue
		}
		if ref != "" || candidate.MediaType != ociManifest || !ValidDigest(candidate.Digest) ||
			candidate.Size <= 0 || candidate.Size > 1<<20 {
			return nil, ErrManifest
		}
		ref, size = candidate.Digest, candidate.Size
	}
	if ref == "" {
		return nil, ErrNotFound
	}
	_, manifest, err := client.readManifest(ctx, ref, ref, credential)
	if err != nil {
		return nil, err
	}
	if int64(len(manifest)) != size {
		return nil, ErrManifest
	}
	return manifest, nil
}

func (client *Client) referrerIndex(ctx context.Context, subject work.Digest, credential secretvalue.Value) (response, error) {
	header := map[string][]string{"Accept": {ociIndex}}
	address := strings.TrimSuffix(client.scope, "/manifests") + "/referrers/" + digestText(subject)
	result, err := client.requestAt(ctx, "GET", address, header, nil, credential)
	if err == nil && result.status == 404 {
		// The OCI fallback tag locates the index. The selected artifact is still read by digest.
		address = client.scope + "/sha256-" + subject.String()
		return client.requestAt(ctx, "GET", address, header, nil, credential)
	}
	return result, err
}
