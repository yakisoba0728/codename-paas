package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

var (
	ErrReference = validate.ErrRegistryReference
	ErrManifest  = errors.New("invalid registry manifest response")
	ErrNotFound  = errors.New("registry manifest was not found")
	tag          = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	bearer       = regexp.MustCompile(`^[A-Za-z0-9_.~+/-]+=*$`)
)

const (
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
	digestHeader   = "Docker-Content-Digest"
)

type scopedCall func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error)

type Client struct {
	scope, image string
	send         scopedCall
}

type response struct {
	status int
	header map[string][]string
	body   []byte
}

type PinnedImage struct {
	Repository string
	Digest     work.Digest
}

func (image PinnedImage) String() string {
	return image.Repository + "@" + digestText(image.Digest)
}

// New binds a trusted registry origin and repository to the supplied egress factory.
func New(origin, name string, send scopedCall) (*Client, error) {
	base, err := validate.RegistryRepository(origin, name)
	if err != nil {
		return nil, err
	}
	scope := base.String() + "/v2/" + name + "/manifests"
	return &Client{scope: scope, image: base.Host + "/" + name, send: send}, nil
}

// Resolve verifies the manifest bytes and returns an immutable image reference.
func (client *Client) Resolve(ctx context.Context, reference string, credential secretvalue.Value) (PinnedImage, error) {
	if client == nil || client.send == nil {
		return PinnedImage{}, ErrReference
	}
	var expected string
	if strings.HasPrefix(reference, "sha256:") {
		if !validDigest(reference) {
			return PinnedImage{}, ErrReference
		}
		expected = reference
	} else if !tag.MatchString(reference) {
		return PinnedImage{}, ErrReference
	}
	digest, _, err := client.readManifest(ctx, reference, expected, credential)
	if err != nil {
		return PinnedImage{}, err
	}
	return PinnedImage{Repository: client.image, Digest: digest}, nil
}

func (client *Client) readManifest(ctx context.Context, reference, expected string, credential secretvalue.Value) (work.Digest, []byte, error) {
	response, err := client.request(ctx, "GET", reference, credential)
	if err != nil {
		return work.Digest{}, nil, err
	}
	if response.status == 404 {
		return work.Digest{}, nil, ErrNotFound
	}
	if response.status != 200 {
		return work.Digest{}, nil, statusError(response.status)
	}
	data := response.body
	mediaTypes := response.header["Content-Type"]
	if len(data) > 1<<20 || len(mediaTypes) != 1 || !validManifest(mediaTypes[0], data) {
		return work.Digest{}, nil, ErrManifest
	}
	digest := sha256.Sum256(data)
	actual := digestText(digest)
	digests := response.header[digestHeader]
	if (expected != "" && actual != expected) || (len(digests) != 0 && !matchesDigest(digests, actual)) {
		return work.Digest{}, nil, ErrManifest
	}
	return digest, data, nil
}

// Exists checks only the digest in the approved repository.
func (client *Client) Exists(ctx context.Context, image PinnedImage, credential secretvalue.Value) (bool, error) {
	if image.Repository != client.image || image.Digest == (work.Digest{}) {
		return false, ErrReference
	}
	digest := digestText(image.Digest)
	response, err := client.request(ctx, "HEAD", digest, credential)
	if err != nil {
		return false, err
	}
	if response.status == 404 {
		return false, nil
	}
	if response.status != 200 {
		return false, statusError(response.status)
	}
	digests := response.header[digestHeader]
	if len(digests) == 0 {
		// Older registries omit the digest header. Verify the pinned bytes.
		_, err := client.Resolve(ctx, digest, credential)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	if !matchesDigest(digests, digest) {
		return false, ErrManifest
	}
	return true, nil
}

func (client *Client) request(ctx context.Context, method, reference string, credential secretvalue.Value) (response, error) {
	header := map[string][]string{
		"Accept": {strings.Join([]string{ociManifest, ociIndex, dockerManifest, dockerIndex}, ", ")},
	}
	address := client.scope + "/" + reference
	return client.requestAt(ctx, method, address, header, nil, credential)
}

func (client *Client) sendRequest(ctx context.Context, method, address, accept string, credential secretvalue.Value) (response, error) {
	return client.requestAt(ctx, method, address, map[string][]string{"Accept": {accept}}, nil, credential)
}

func (client *Client) requestAt(ctx context.Context, method, address string, header map[string][]string,
	body []byte, credential secretvalue.Value) (response, error) {
	if credential == (secretvalue.Value{}) {
		status, headers, body, err := client.send(ctx, address, method, address, header, body)
		return response{status: status, header: headers, body: body}, err
	}
	var result response
	err := credential.Reveal(func(value []byte) error {
		authorization, err := registryAuthorization(value)
		if err != nil {
			return err
		}
		defer clear(authorization)
		header["Authorization"] = []string{string(authorization)}
		defer delete(header, "Authorization")
		result.status, result.header, result.body, err = client.send(ctx, address, method, address, header, body)
		return err
	})
	return result, err
}

func registryAuthorization(value []byte) ([]byte, error) {
	if len(value) == 0 || len(value) > 8192 {
		return nil, ErrReference
	}
	if user, password, basic := bytes.Cut(value, []byte(":")); basic {
		if len(user) == 0 || len(password) == 0 || bytes.ContainsAny(value, "\r\n\x00") {
			return nil, ErrReference
		}
		return base64.StdEncoding.AppendEncode([]byte("Basic "), value), nil
	}
	if !bearer.Match(value) {
		return nil, ErrReference
	}
	return append([]byte("Bearer "), value...), nil
}

func validManifest(header string, data []byte) bool {
	mediaType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return false
	}
	var envelope struct {
		SchemaVersion int
		MediaType     string
		Config        *struct{}
		Layers        []json.RawMessage
		Manifests     []json.RawMessage
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.SchemaVersion != 2 ||
		(envelope.MediaType != "" && envelope.MediaType != mediaType) {
		return false
	}
	switch mediaType {
	case ociManifest, dockerManifest:
		return envelope.Config != nil && envelope.Layers != nil
	case ociIndex, dockerIndex:
		return len(envelope.Manifests) > 0
	default:
		return false
	}
}

func matchesDigest(headerValues []string, digest string) bool {
	return len(headerValues) == 1 && headerValues[0] == digest
}

func digestText(digest work.Digest) string {
	return "sha256:" + hex.EncodeToString(digest[:])
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func statusError(status int) error {
	return fmt.Errorf("%w: status %d", ErrManifest, status)
}

// Deleter binds GC to the configured registry repository and its write credential.
type Deleter struct {
	Client     *Client
	Credential secretvalue.Value
}

func (d Deleter) Delete(ctx context.Context, digest work.Digest) error {
	if d.Client == nil || d.Client.send == nil || digest == (work.Digest{}) {
		return ErrReference
	}
	response, err := d.Client.request(ctx, "DELETE", digestText(digest), d.Credential)
	if err != nil {
		return err
	}
	switch response.status {
	case 202, 404:
		return nil
	default:
		return &DeleteResponseError{Status: response.status}
	}
}

// DeleteResponseError records a registry rejection without retaining its headers or body.
type DeleteResponseError struct {
	Status int
}

func (e *DeleteResponseError) Unwrap() error { return ErrManifest }
func (e *DeleteResponseError) Error() string { return statusError(e.Status).Error() }

// ClientRejection reports a client error that leaves the deletion unconfirmed.
func (e *DeleteResponseError) ClientRejection() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 404
}

// Repository identifies the exact HTTPS repository bound to this client.
func (client *Client) Repository() string {
	if client == nil || client.send == nil {
		return ""
	}
	return "https://" + client.image
}

func (d Deleter) CollectionRepository() string { return d.Client.Repository() }
