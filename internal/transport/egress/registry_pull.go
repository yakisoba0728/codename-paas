package egress

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"runtime"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const (
	ociManifestType       = "application/vnd.oci.image.manifest.v1+json"
	dockerManifestType    = "application/vnd.docker.distribution.manifest.v2+json"
	ociIndexType          = "application/vnd.oci.image.index.v1+json"
	dockerIndexType       = "application/vnd.docker.distribution.manifest.list.v2+json"
	registryManifestLimit = 1 << 20
	registryArchiveLimit  = 2 << 30
)

var errRegistryImage = errors.New("registry image failed to verify")

type registryDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *registryPlatform `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type registryPlatform struct {
	OS, Architecture, Variant string
}

type registryManifest struct {
	SchemaVersion     int
	MediaType         string
	Config            registryDescriptor
	Layers, Manifests []registryDescriptor
}

// WriteRegistryArchive writes a digest-verified OCI layout for the local platform.
func (c *Client) WriteRegistryArchive(ctx context.Context, dst io.Writer, pinned string, credential secretvalue.Value) error {
	repository, digest, found := strings.Cut(pinned, "@")
	host, path, _ := strings.Cut(repository, "/")
	if !found || !validate.OCIRepository(repository) || !validRegistryDigest(digest) {
		return errRegistryImage
	}
	transport := &http.Transport{
		DialContext:        c.dial,
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots},
		DisableCompression: true, MaxResponseHeaderBytes: maxHeaders,
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: callTimeout,
	}
	defer transport.CloseIdleConnections()
	origin := url.URL{Scheme: "https", Host: host, Path: "/v2/" + path + "/"}
	httpClient := &http.Client{Transport: transport, CheckRedirect: registryRedirect(origin)}
	var authorization []byte
	if err := credential.Reveal(func(raw []byte) error {
		value, err := validate.ParseRegistryCredential(raw)
		if err != nil {
			return errRegistryImage
		}
		if len(value.Token) == 0 {
			authorization = base64.StdEncoding.AppendEncode([]byte("Basic "), raw)
		} else {
			authorization = append([]byte("Bearer "), value.Token...)
		}
		return nil
	}); err != nil {
		return err
	}
	defer clear(authorization)
	pull := registryArchive{client: httpClient, origin: origin, authorization: authorization,
		archive: tar.NewWriter(dst), remaining: registryArchiveLimit, written: make(map[string]int64)}
	return pull.write(ctx, repository, digest)
}

func registryRedirect(origin url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		candidate := req.URL
		if len(via) > maxRedirects || candidate.Scheme != origin.Scheme || candidate.Host != origin.Host ||
			candidate.User != nil || candidate.RawPath != "" || candidate.Opaque != "" ||
			path.Clean(candidate.Path) != candidate.Path ||
			!strings.HasPrefix(candidate.Path, origin.Path) {
			req.Header.Del("Authorization")
			return errRegistryImage
		}
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
		return nil
	}
}

type registryArchive struct {
	client        *http.Client
	origin        url.URL
	authorization []byte
	archive       *tar.Writer
	written       map[string]int64
	remaining     int64
}

func (r *registryArchive) get(ctx context.Context, resource, digest string) (*http.Response, error) {
	address := r.origin
	address.Path += resource + "/" + digest
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, errRegistryImage
	}
	request.Header.Set("Authorization", string(r.authorization))
	if resource == "manifests" {
		request.Header.Set("Accept", strings.Join([]string{ociManifestType, dockerManifestType, ociIndexType, dockerIndexType}, ", "))
	}
	response, err := r.client.Do(request)
	if err != nil {
		return nil, errRegistryImage
	}
	headerDigest := response.Header.Get("Docker-Content-Digest")
	if response.StatusCode != http.StatusOK || (headerDigest != "" && headerDigest != digest) {
		_ = response.Body.Close()
		return nil, errRegistryImage
	}
	return response, nil
}

func (r *registryArchive) write(ctx context.Context, repository, digest string) error {
	root, manifest, err := r.readManifest(ctx, digest)
	if err != nil {
		return err
	}
	if root.MediaType == ociIndexType || root.MediaType == dockerIndexType {
		manifest, err = r.platformManifest(ctx, manifest.Manifests)
		if err != nil {
			return err
		}
	}
	if len(manifest.Layers) > 128 {
		return errRegistryImage
	}
	for _, blob := range append([]registryDescriptor{manifest.Config}, manifest.Layers...) {
		if err := r.blob(ctx, blob); err != nil {
			return err
		}
	}
	root.Annotations = map[string]string{
		"io.containerd.image.name":          repository + ":codename-" + digest[len("sha256:"):],
		"org.opencontainers.image.ref.name": "codename-" + digest[len("sha256:"):],
	}
	index, err := json.Marshal(struct {
		SchemaVersion int                  `json:"schemaVersion"`
		Manifests     []registryDescriptor `json:"manifests"`
	}{2, []registryDescriptor{root}})
	if err != nil {
		return errRegistryImage
	}
	if err := r.writeFile("index.json", index); err != nil {
		return err
	}
	if err := r.writeFile("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)); err != nil {
		return err
	}
	return r.archive.Close()
}

func (r *registryArchive) platformManifest(ctx context.Context, images []registryDescriptor) (registryManifest, error) {
	for _, image := range images {
		if image.Platform == nil || image.Platform.OS != "linux" || image.Platform.Architecture != runtime.GOARCH {
			continue
		}
		if image.MediaType != ociManifestType && image.MediaType != dockerManifestType {
			continue
		}
		descriptor, manifest, err := r.readManifest(ctx, image.Digest)
		if err != nil || descriptor.MediaType != image.MediaType || descriptor.Size != image.Size {
			return registryManifest{}, errRegistryImage
		}
		return manifest, nil
	}
	return registryManifest{}, errRegistryImage
}

func (r *registryArchive) readManifest(ctx context.Context, digest string) (registryDescriptor, registryManifest, error) {
	var manifest registryManifest
	if !validRegistryDigest(digest) {
		return registryDescriptor{}, manifest, errRegistryImage
	}
	reply, err := r.get(ctx, "manifests", digest)
	if err != nil {
		return registryDescriptor{}, manifest, err
	}
	defer func() { _ = reply.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(reply.Body, registryManifestLimit+1))
	kind, _, _ := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || len(data) > registryManifestLimit || registryDigest(sha256.Sum256(data)) != digest ||
		json.Unmarshal(data, &manifest) != nil || manifest.SchemaVersion != 2 ||
		(manifest.MediaType != "" && manifest.MediaType != kind) {
		return registryDescriptor{}, registryManifest{}, errRegistryImage
	}
	switch kind {
	case ociManifestType, dockerManifestType, ociIndexType, dockerIndexType:
	default:
		return registryDescriptor{}, registryManifest{}, errRegistryImage
	}
	if err := r.writeFile("blobs/sha256/"+digest[len("sha256:"):], data); err != nil {
		return registryDescriptor{}, registryManifest{}, err
	}
	return registryDescriptor{MediaType: kind, Digest: digest, Size: int64(len(data))}, manifest, nil
}

func (r *registryArchive) blob(ctx context.Context, blob registryDescriptor) error {
	if !validRegistryDigest(blob.Digest) || blob.Size < 0 {
		return errRegistryImage
	}
	if size, exists := r.written[blob.Digest]; exists {
		if size != blob.Size {
			return errRegistryImage
		}
		return nil
	}
	if blob.Size > r.remaining {
		return errRegistryImage
	}
	reply, err := r.get(ctx, "blobs", blob.Digest)
	if err != nil {
		return err
	}
	defer func() { _ = reply.Body.Close() }()
	if (reply.ContentLength >= 0 && reply.ContentLength != blob.Size) ||
		r.archive.WriteHeader(&tar.Header{Name: "blobs/sha256/" + blob.Digest[len("sha256:"):], Size: blob.Size, Mode: 0o600}) != nil {
		return errRegistryImage
	}
	hash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(r.archive, hash), reply.Body, blob.Size); err != nil ||
		registryDigest([32]byte(hash.Sum(nil))) != blob.Digest {
		return errRegistryImage
	}
	if extra, err := io.Copy(io.Discard, io.LimitReader(reply.Body, 1)); extra != 0 || err != nil {
		return errRegistryImage
	}
	r.remaining -= blob.Size
	r.written[blob.Digest] = blob.Size
	return nil
}

func (r *registryArchive) writeFile(path string, data []byte) error {
	if err := r.archive.WriteHeader(&tar.Header{Name: path, Size: int64(len(data)), Mode: 0o600}); err != nil {
		return err
	}
	_, err := io.Copy(r.archive, bytes.NewReader(data))
	return err
}

func validRegistryDigest(value string) bool {
	text, found := strings.CutPrefix(value, "sha256:")
	return found && len(text) == sha256.Size*2 && strings.Trim(text, "0123456789abcdef") == ""
}

func registryDigest(digest [32]byte) string {
	return "sha256:" + hex.EncodeToString(digest[:])
}
