package ociregistry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const uploadChunk = 256 << 10

var uploadID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type OCIContent func(work.Digest, int64) (io.Reader, error)

// PublishOCI publishes by digest to this client’s approved repository.
func (client *Client) PublishOCI(ctx context.Context, digest work.Digest, manifest []byte, open OCIContent,
	credential secretvalue.Value) (PinnedImage, error) {
	if client == nil || client.send == nil || open == nil || len(manifest) == 0 || len(manifest) > 1<<20 ||
		sha256.Sum256(manifest) != digest || !validManifest(ociManifest, manifest) {
		return PinnedImage{}, ErrManifest
	}
	var imageManifest struct {
		Config manifestBlob
		Layers []manifestBlob
	}
	if err := json.Unmarshal(manifest, &imageManifest); err != nil || len(imageManifest.Layers) > 128 {
		return PinnedImage{}, ErrManifest
	}
	pinned := PinnedImage{Repository: client.image, Digest: digest}
	present, err := client.Exists(ctx, pinned, credential)
	if err != nil || present {
		return pinned, err
	}
	for _, blob := range append([]manifestBlob{imageManifest.Config}, imageManifest.Layers...) {
		if err := client.publishBlob(ctx, blob, open, credential); err != nil {
			return PinnedImage{}, err
		}
	}
	address := client.scope + "/" + digestText(digest)
	response, err := client.requestAt(ctx, "PUT", address, map[string][]string{"Content-Type": {ociManifest}}, manifest, credential)
	if err != nil {
		return PinnedImage{}, err
	}
	if response.status != 201 || !matchesDigest(response.header[digestHeader], digestText(digest)) {
		return PinnedImage{}, statusError(response.status)
	}
	return client.Resolve(ctx, digestText(digest), credential)
}

type manifestBlob struct {
	Digest string
	Size   int64
}

func (client *Client) publishBlob(ctx context.Context, blob manifestBlob, open OCIContent, credential secretvalue.Value) error {
	if !ValidDigest(blob.Digest) || blob.Size < 0 || blob.Size > 1<<30 {
		return ErrManifest
	}
	blobs := strings.TrimSuffix(client.scope, "/manifests") + "/blobs/"
	probe, err := client.requestAt(ctx, "HEAD", blobs+blob.Digest, map[string][]string{}, nil, credential)
	if err != nil {
		return err
	}
	switch probe.status {
	case 200:
		if values := probe.header[digestHeader]; len(values) > 0 && !matchesDigest(values, blob.Digest) {
			return ErrManifest
		}
		return nil
	case 404:
	default:
		return statusError(probe.status)
	}
	var digest work.Digest
	if _, err := hex.Decode(digest[:], []byte(strings.TrimPrefix(blob.Digest, "sha256:"))); err != nil {
		return ErrManifest
	}
	body, err := open(digest, blob.Size)
	if err != nil {
		return err
	}
	return client.uploadBlob(ctx, blobs+"uploads/", blob, body, credential)
}

func (client *Client) uploadBlob(ctx context.Context, base string, blob manifestBlob, body io.Reader,
	credential secretvalue.Value) error {
	reply, err := client.requestAt(ctx, "POST", base, map[string][]string{}, nil, credential)
	if err != nil {
		return err
	}
	location, err := uploadLocation(base, reply)
	if err != nil {
		return err
	}
	hash := sha256.New()
	buffer := make([]byte, uploadChunk)
	for offset := int64(0); offset < blob.Size; {
		data := buffer[:min(int64(len(buffer)), blob.Size-offset)]
		if _, err := io.ReadFull(body, data); err != nil {
			return err
		}
		_, _ = hash.Write(data)
		headers := map[string][]string{
			"Content-Type":  {"application/octet-stream"},
			"Content-Range": {fmt.Sprintf("%d-%d", offset, offset+int64(len(data))-1)},
		}
		reply, err = client.requestAt(ctx, "PATCH", location.String(), headers, data, credential)
		if err != nil {
			return err
		}
		location, err = uploadLocation(base, reply)
		if err != nil {
			return err
		}
		offset += int64(len(data))
	}
	if digestText(work.Digest(hash.Sum(nil))) != blob.Digest {
		return ErrManifest
	}
	query := location.Query()
	query.Set("digest", blob.Digest)
	location.RawQuery = query.Encode()
	reply, err = client.requestAt(ctx, "PUT", location.String(), map[string][]string{"Content-Type": {"application/octet-stream"}}, nil, credential)
	if err != nil {
		return err
	}
	if reply.status != 201 || !matchesDigest(reply.header[digestHeader], blob.Digest) {
		return statusError(reply.status)
	}
	return nil
}

func uploadLocation(base string, reply response) (*url.URL, error) {
	if reply.status != 202 {
		return nil, statusError(reply.status)
	}
	locations := reply.header["Location"]
	if len(locations) != 1 || len(locations[0]) > 4096 {
		return nil, ErrReference
	}
	root, err := url.Parse(base)
	if err != nil {
		return nil, ErrReference
	}
	location, err := root.Parse(locations[0])
	if err != nil {
		return nil, ErrReference
	}
	name, ok := strings.CutPrefix(location.Path, root.Path)
	if !ok || location.Scheme != root.Scheme || location.Host != root.Host || location.User != nil ||
		location.Fragment != "" || location.RawPath != "" || !uploadID.MatchString(name) {
		return nil, ErrReference
	}
	query, err := url.ParseQuery(location.RawQuery)
	if err != nil || len(query) > 1 || (len(query) == 1 && len(query["_state"]) != 1) {
		return nil, ErrReference
	}
	return location, nil
}
