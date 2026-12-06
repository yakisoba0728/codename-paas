//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// The lab's OCI registry stands for a public registry: the distribution registry with TLS at the lab's registry
// address, which the roles reach from the role network's namespace as https://registry.lab.example.test and trust
// through the lab CA. It takes anonymous pulls and pushes, as a public repository takes anonymous pulls. The external CI
// of the deploy journey publishes to it from the lab's ci address: the test binary, in a container of its own on the
// lab network, pushes the image the journey built, an approval artifact whose subject is the image, and the OCI
// referrers fallback tag, since the registry serves no Referrers API. The roles find the approval through that tag as
// the OCI distribution specification has clients do.

const (
	registryRole  = "registry"
	publisherRole = "ci"
	// publishDirectory is where the publisher's container finds the image's OCI layout.
	publishDirectory = "/publish"

	ociManifestType = "application/vnd.oci.image.manifest.v1+json"
	ociIndexType    = "application/vnd.oci.image.index.v1+json"
	ociEmptyType    = "application/vnd.oci.empty.v1+json"
	// approvalType and approvalAnnotation are the artifact type and annotation the install documentation gives the
	// approval of an externally built image.
	approvalType       = "application/vnd.codename.oci-approval.v1+json"
	approvalAnnotation = "example.codename.oci-approval.v1"
)

// startRegistry starts the lab registry with the pinned distribution image at the lab's registry address. The registry
// keeps its blobs in memory.
func (s *fullStack) startRegistry() {
	s.t.Helper()
	dir := filepath.Join(s.lab.dir, registryRole)
	require(s.t, os.Mkdir(dir, 0o700))
	certificate, key := s.lab.issue(s.lab.host(registryRole))
	require(s.t, os.WriteFile(filepath.Join(dir, "tls.crt"), certificate, 0o600))
	require(s.t, os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600))
	s.removeOnCleanup(registryRole)
	// A tmpfs at /var/lib/registry takes the place of the image's volume, so the registry leaves no volume behind. Its
	// debug listener stays on its own loopback.
	s.run(append(append([]string{"-d", "--name", s.container(registryRole), "--network", s.lab.name,
		"--ip", s.lab.hostAddress(registryRole).String(), "--network-alias", s.lab.host(registryRole)}, s.lab.hosts()...),
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=443", "--tmpfs", "/var/lib/registry",
		"-e", "REGISTRY_HTTP_ADDR=:443", "-e", "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt", "-e", "REGISTRY_HTTP_TLS_KEY=/certs/tls.key",
		"-e", "REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:5001", "-e", "REGISTRY_LOG_LEVEL=info", "-e", "OTEL_TRACES_EXPORTER=none",
		"-v", dir+":/certs:ro", pinnedImage(s.t, "registry"))...)
	s.wait("the lab registry", registryRole, func() bool {
		_, err := execargv.RunProductFixtureDocker(s.ctx, "exec", s.container(registryRole), "nc", "-z", "127.0.0.1", "443")
		return err == nil
	})
}

// registryOrigin is the registry's origin as registry accounts name it.
func (s *fullStack) registryOrigin() string { return "https://" + s.lab.host(registryRole) }

// publishJob is what the external CI publishes: the image of the OCI layout under publishDirectory, by its manifest
// digest, to Repository at Registry with Tag, and the approval artifact whose annotation is Approval.
type publishJob struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Image      string `json:"image"`
	Approval   string `json:"approval"`
}

// publishedPrefix starts the line in which the publisher reports what it published.
const publishedPrefix = "published "

// publish runs the external CI in a container of its own at the lab's ci address with the image's OCI layout, and
// returns the approval artifact's digest. The container ends with the publication.
func (s *fullStack) publish(layout string, job publishJob, credential []byte) string {
	s.t.Helper()
	spec, err := json.Marshal(job)
	require(s.t, err)
	binary, err := os.Executable()
	require(s.t, err)
	s.removeOnCleanup(publisherRole)
	args := []string{"--rm", "--name", s.container(publisherRole)}
	if len(credential) == 0 {
		args = append(args, "--network", s.lab.name, "--ip", s.lab.hostAddress(publisherRole).String())
		args = append(args, s.lab.hosts()...)
	} else {
		// Every address in the private R6 subnet is already assigned to a running fixture.
		args = append(args, "--network", "container:"+s.container(roleNetworkRole))
	}
	args = append(args,
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--tmpfs", "/var/lib/postgresql", "-v", binary+":/probe:ro", "-v", layout+":"+publishDirectory+":ro")
	if len(credential) != 0 {
		file := filepath.Join(s.dir, "registry-fixture-auth")
		require(s.t, os.WriteFile(file, credential, 0o400))
		defer func() { require(s.t, os.Remove(file)) }()
		args = append(args, "-v", file+":/registry-auth:ro", "-e", "CN_E2E_PUBLISH_AUTH=1")
	}
	args = append(append(args, s.lab.trust()...), "-e", "CN_E2E_PUBLISH="+string(spec), "--entrypoint", "/probe", verifyPeerImage,
		"-test.run", "^TestLabRegistryPublisher$", "-test.v", "-test.timeout=5m")
	out := s.run(args...)
	for line := range strings.Lines(string(out)) {
		if fields := strings.Fields(strings.TrimPrefix(line, publishedPrefix)); strings.HasPrefix(line, publishedPrefix) &&
			len(fields) == 2 && fields[0] == job.Image {
			return fields[1]
		}
	}
	s.t.Fatalf("the external CI did not report the publication: %s", redacted(out))
	return ""
}

// TestLabRegistryPublisher is the deploy journey's external CI. It runs only in a stack's publisher container on the lab
// network, which a stack starts with its job in CN_E2E_PUBLISH and the image's OCI layout under publishDirectory.
func TestLabRegistryPublisher(t *testing.T) {
	spec := os.Getenv("CN_E2E_PUBLISH")
	if spec == "" {
		t.Skip("the deploy journey's external CI, run in a stack's publisher container on the lab network")
	}
	var job publishJob
	require(t, json.Unmarshal([]byte(spec), &job))
	p := &publisher{t: t, ctx: fixtureContext(t), registry: "https://" + job.Registry,
		client: &http.Client{Transport: &http.Transport{}, Timeout: 30 * time.Second}}
	if os.Getenv("CN_E2E_PUBLISH_AUTH") == "1" {
		raw, err := os.ReadFile("/registry-auth")
		require(t, err)
		defer clear(raw)
		user, password, valid := strings.Cut(string(raw), ":")
		if !valid || user == "" || password == "" {
			t.Fatal("invalid fixture registry credential")
		}
		p.user, p.password = user, password
	}
	p.base = p.registry + "/v2/" + job.Repository
	p.ready()

	manifest := p.layoutBlob(job.Image)
	var image struct {
		MediaType string          `json:"mediaType"`
		Config    ociDescriptor   `json:"config"`
		Layers    []ociDescriptor `json:"layers"`
	}
	require(t, json.Unmarshal(manifest, &image))
	if image.MediaType != ociManifestType || len(image.Layers) == 0 {
		t.Fatalf("the layout's image %s is a %q with %d layers, not an OCI image manifest", job.Image, image.MediaType, len(image.Layers))
	}
	for _, blob := range append([]ociDescriptor{image.Config}, image.Layers...) {
		p.pushBlob(blob.Digest, p.layoutBlob(blob.Digest))
	}
	p.pushManifest(job.Tag, ociManifestType, manifest, job.Image)

	empty := []byte("{}")
	emptyBlob := ociDescriptor{MediaType: ociEmptyType, Digest: digestOf(empty), Size: int64(len(empty))}
	p.pushBlob(emptyBlob.Digest, empty)
	approval, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ociManifestType, "artifactType": approvalType,
		"config": emptyBlob, "layers": []ociDescriptor{emptyBlob},
		"subject":     ociDescriptor{MediaType: ociManifestType, Digest: job.Image, Size: int64(len(manifest))},
		"annotations": map[string]string{approvalAnnotation: job.Approval}})
	require(t, err)
	approvalDigest := digestOf(approval)
	p.pushManifest(approvalDigest, ociManifestType, approval, approvalDigest)
	// The registry has no Referrers API, so the referrers of the image are listed in an index at the fallback tag.
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ociIndexType, "manifests": []ociDescriptor{{
		MediaType: ociManifestType, Digest: approvalDigest, Size: int64(len(approval)), ArtifactType: approvalType}}})
	require(t, err)
	p.pushManifest("sha256-"+strings.TrimPrefix(job.Image, "sha256:"), ociIndexType, index, digestOf(index))

	if status, _ := p.call(http.MethodGet, p.base+"/referrers/"+job.Image, nil, map[string]string{"Accept": ociIndexType}); status != http.StatusNotFound && status != http.StatusOK {
		t.Fatalf("the registry answers the Referrers API with %d", status)
	}
	for reference, want := range map[string][]byte{job.Image: manifest, job.Tag: manifest, approvalDigest: approval} {
		if status, body := p.call(http.MethodGet, p.base+"/manifests/"+reference, nil,
			map[string]string{"Accept": ociManifestType}); status != http.StatusOK || !bytes.Equal(body, want) {
			t.Fatalf("the registry answers %s with %d and other bytes", reference, status)
		}
	}
	fmt.Println(publishedPrefix + job.Image + " " + approvalDigest)
}

// ociDescriptor is an OCI content descriptor.
type ociDescriptor struct {
	MediaType    string `json:"mediaType"`
	Digest       string `json:"digest"`
	Size         int64  `json:"size"`
	ArtifactType string `json:"artifactType,omitempty"`
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// publisher pushes to one repository of the lab registry over the OCI distribution API.
type publisher struct {
	t              *testing.T
	ctx            context.Context
	client         *http.Client
	registry, base string
	user, password string
}

// ready waits for the registry to answer the API's base endpoint.
func (p *publisher) ready() {
	p.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		status, _, err := p.send(http.MethodGet, p.registry+"/v2/", nil, nil)
		if err == nil && status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("the lab registry did not answer: status %d, %v", status, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// layoutBlob reads a blob of the image's OCI layout and requires its digest.
func (p *publisher) layoutBlob(digest string) []byte {
	p.t.Helper()
	hexDigest, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || strings.ContainsAny(hexDigest, "/.") {
		p.t.Fatalf("unexpected digest %q", digest)
	}
	data, err := os.ReadFile(filepath.Join(publishDirectory, "blobs", "sha256", hexDigest))
	require(p.t, err)
	if digestOf(data) != digest {
		p.t.Fatalf("the layout's blob %s has another digest", digest)
	}
	return data
}

// pushBlob uploads a blob the repository lacks in one request after opening an upload session.
func (p *publisher) pushBlob(digest string, data []byte) {
	p.t.Helper()
	if status, _ := p.call(http.MethodHead, p.base+"/blobs/"+digest, nil, nil); status == http.StatusOK {
		return
	}
	status, header, err := p.send(http.MethodPost, p.base+"/blobs/uploads/", nil, nil)
	require(p.t, err)
	if status != http.StatusAccepted {
		p.t.Fatalf("opening an upload of %s: status %d", digest, status)
	}
	base, err := url.Parse(p.base)
	require(p.t, err)
	location, err := base.Parse(header.Get("Location"))
	require(p.t, err)
	query := location.Query()
	query.Set("digest", digest)
	location.RawQuery = query.Encode()
	if status, _ := p.call(http.MethodPut, location.String(), data, map[string]string{"Content-Type": "application/octet-stream"}); status != http.StatusCreated {
		p.t.Fatalf("uploading %s: status %d", digest, status)
	}
}

// pushManifest puts a manifest at reference and requires the registry to report it by digest.
func (p *publisher) pushManifest(reference, mediaType string, data []byte, digest string) {
	p.t.Helper()
	status, header, err := p.send(http.MethodPut, p.base+"/manifests/"+reference, data, map[string]string{"Content-Type": mediaType})
	require(p.t, err)
	if status != http.StatusCreated || header.Get("Docker-Content-Digest") != digest {
		p.t.Fatalf("putting the manifest %s: status %d, digest %q, want %s", reference, status, header.Get("Docker-Content-Digest"), digest)
	}
}

// call sends a request and returns its status and body; a request that fails ends the test.
func (p *publisher) call(method, address string, body []byte, header map[string]string) (int, []byte) {
	p.t.Helper()
	request, err := p.request(method, address, body, header)
	require(p.t, err)
	response, err := p.client.Do(request)
	require(p.t, err)
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	require(p.t, err)
	return response.StatusCode, data
}

func (p *publisher) send(method, address string, body []byte, header map[string]string) (int, http.Header, error) {
	request, err := p.request(method, address, body, header)
	if err != nil {
		return 0, nil, err
	}
	response, err := p.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, response.Header, nil
}

func (p *publisher) request(method, address string, body []byte, header map[string]string) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(p.ctx, method, address, reader)
	if err != nil {
		return nil, err
	}
	for name, value := range header {
		request.Header.Set(name, value)
	}
	if p.user != "" && method != http.MethodGet && method != http.MethodHead {
		request.SetBasicAuth(p.user, p.password)
	}
	return request, nil
}
