//go:build integration

package testkit

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/codename-dev/codename/internal/platform/redact"
)

const (
	OCIImage   = "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	dindImage  = "docker.io/library/docker:29.10.1-dind@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679"
	maxArchive = 32 << 20
	// buildkitImage is the builder's pinned BuildKit, which the builder's startup check requires on its engine.
	buildkitImage = "docker.io/moby/buildkit:v0.35.1-rootless@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be"
)

// builderArchives names the OCI archives that `scripts/ci/prepare-runner dind-images`
// stages in CN_TEST_DIND_BUILDER_IMAGE_DIR for the builder's pinned images.
var builderArchives = map[string]string{dindImage: "docker.tar", buildkitImage: "buildkit.tar"}

type DinDOptions struct {
	Prefix      string
	UnixSocket  bool
	RelayBinary string
	SingleNode  bool
	// Standalone starts a single daemon with no outer network for socket-only tests.
	Standalone bool
}

// DinDNode exposes the CLI and, when requested, the SDK for its private daemon.
type DinDNode struct {
	node        testcontainers.Container
	host        dockerRun
	socket      string
	Name        string
	ImageID     string
	RelaySocket string
}

func (node DinDNode) NewClient() (*client.Client, error) {
	if node.socket == "" {
		return nil, errors.New("DinD Unix socket not enabled")
	}
	return client.New(client.WithHost("unix://" + node.socket))
}

// LoadPinnedImage transfers the OCI archive without granting the nested daemon egress.
func (node DinDNode) LoadPinnedImage(ctx context.Context, reference string) error {
	limit := int64(maxArchive)
	var prepared string
	archiveName, builder := builderArchives[reference]
	if builder {
		prepared = os.Getenv("CN_TEST_DIND_BUILDER_IMAGE_DIR")
		// The builder uses the full DinD firewall helper and the rootless BuildKit image.
		// Prepared archives name them by digest alone, which the pinned reference resolves to.
		repository, digest, _ := strings.Cut(reference, "@")
		if name, _, tagged := strings.Cut(repository[strings.LastIndex(repository, "/")+1:], ":"); tagged {
			repository = repository[:strings.LastIndex(repository, "/")+1] + name
		}
		reference = repository + "@" + digest
		limit = 512 << 20
	}
	if !pinnedOCI.MatchString(reference) {
		return errors.New("DinD fixture image must be pinned by digest")
	}
	nested, err := node.NewClient()
	if err != nil {
		return err
	}
	defer nested.Close()
	if prepared != "" {
		return loadPreparedBuilderImage(ctx, nested, prepared, archiveName, reference, limit)
	}
	if _, err := node.host.client.ImageInspect(ctx, reference); err != nil {
		if err := node.host.provider.PullImage(ctx, reference); err != nil {
			return err
		}
	}
	return loadPinnedImage(ctx, node.host.client, nested, reference, limit)
}

func loadPreparedBuilderImage(ctx context.Context, nested *client.Client, directory, name, reference string, maxSize int64) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	archive, err := root.Open(name)
	if err != nil {
		return err
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSize {
		return errors.New("prepared Docker fixture exceeds its archive bounds")
	}
	return loadImageArchive(ctx, nested, io.LimitReader(archive, maxSize), reference)
}

// LoadLocalPinnedImage stages a preloaded digest in an isolated Docker daemon without pulling images.
func LoadLocalPinnedImage(ctx context.Context, source, nested *client.Client, reference string) error {
	repository, digest, hasDigest := strings.Cut(reference, "@")
	name, tag, hasTag := strings.Cut(repository, ":")
	if !hasDigest || !pinnedOCI.MatchString(name+"@"+digest) || (hasTag && !pinnedTag.MatchString(tag)) {
		return errors.New("Docker fixture image must be pinned by digest")
	}
	if _, err := source.ImageInspect(ctx, reference); err != nil {
		return err
	}
	return loadPinnedImage(ctx, source, nested, reference, 512<<20)
}

func loadPinnedImage(ctx context.Context, source, nested *client.Client, reference string, maxSize int64) (resultErr error) {
	archive, err := source.ImageSave(ctx, []string{reference})
	if err != nil {
		return err
	}
	defer archive.Close()
	file, err := os.CreateTemp("", "cn-dind-image-*.tar")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close(), os.Remove(file.Name())) }()
	bounded := &io.LimitedReader{R: archive, N: maxSize + 1}
	archiveErr := nameArchiveImage(file, bounded, reference)
	if archiveErr == nil {
		_, archiveErr = io.Copy(io.Discard, bounded)
	}
	if bounded.N == 0 {
		return fmt.Errorf("OCI fixture %s exceeded the %d-byte archive budget", reference, maxSize)
	}
	if archiveErr != nil {
		return fmt.Errorf("stage OCI fixture archive for %s: %w", reference, archiveErr)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return loadImageArchive(ctx, nested, io.LimitReader(file, maxSize), reference)
}

func loadImageArchive(ctx context.Context, nested *client.Client, archive io.Reader, reference string) error {
	loaded, err := nested.ImageLoad(ctx, archive)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, io.LimitReader(loaded, 1<<20))
	if err = errors.Join(err, loaded.Close()); err != nil {
		return err
	}
	_, err = nested.ImageInspect(ctx, reference)
	return err
}

func nameArchiveImage(destination io.Writer, source io.Reader, reference string) error {
	archive := tar.NewReader(source)
	out := tar.NewWriter(destination)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return out.Close()
		}
		if err != nil {
			return err
		}
		if header.Name != "index.json" {
			if err := out.WriteHeader(header); err != nil {
				return err
			}
			if _, err := io.Copy(out, archive); err != nil {
				return err
			}
			continue
		}
		imageIndex, err := nameImageIndex(io.LimitReader(archive, 1<<20), reference)
		if err != nil {
			return err
		}
		header.Size = int64(len(imageIndex))
		if err := out.WriteHeader(header); err != nil {
			return err
		}
		if _, err := out.Write(imageIndex); err != nil {
			return err
		}
	}
}

func nameImageIndex(archive io.Reader, reference string) ([]byte, error) {
	repo, digest, _ := strings.Cut(reference, "@")
	repo, _, _ = strings.Cut(repo, ":")
	const tag = "cn-dind-fixture"
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Size        int64             `json:"size"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.NewDecoder(archive).Decode(&index); err != nil {
		return nil, err
	}
	matches := index.Manifests[:0]
	for _, entry := range index.Manifests {
		if entry.Digest == digest {
			matches = append(matches, entry)
		}
	}
	if len(matches) != 1 {
		return nil, errors.New("OCI archive index does not name exactly one requested digest")
	}
	index.Manifests = matches
	manifest := &index.Manifests[0]
	if manifest.Annotations == nil {
		manifest.Annotations = make(map[string]string)
	}
	manifest.Annotations["io.containerd.image.name"] = repo + ":" + tag
	manifest.Annotations["org.opencontainers.image.ref.name"] = tag
	return json.Marshal(index)
}

var (
	pinnedOCI = regexp.MustCompile(`^[a-z0-9./_-]+@sha256:[a-f0-9]{64}$`)
	pinnedTag = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
)

// Docker runs Docker argv inside this node, using its Unix socket.
func (node DinDNode) Docker(ctx context.Context, args ...string) (string, error) {
	return node.exec(ctx, append([]string{"docker", "--host=unix:///var/run/docker.sock"}, args...)...)
}

// DropInboundTCP enters only the given nested container's network namespace.
// The returned undo function has to run before that container is removed.
func (node DinDNode) DropInboundTCP(ctx context.Context, containerID string, port uint16) (func(context.Context) error, error) {
	pid, err := node.Docker(ctx, "container", "inspect", "--format={{.State.Pid}}", "--", containerID)
	if err != nil {
		return nil, err
	}
	number, err := strconv.ParseUint(pid, 10, 32)
	if err != nil || number <= 1 {
		return nil, errors.New("invalid nested container PID for network fault")
	}
	apply := func(ctx context.Context, operation string) error {
		_, err := node.exec(ctx, "nsenter", "-t", pid, "-n", "iptables", "-w", "2", operation,
			"INPUT", "-p", "tcp", "--dport", strconv.FormatUint(uint64(port), 10), "-j", "DROP")
		return err
	}
	if err := apply(ctx, "-I"); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return apply(ctx, "-D") }, nil
}

func (node DinDNode) exec(ctx context.Context, args ...string) (string, error) {
	code, reader, err := node.node.Exec(ctx, args, tcexec.Multiplexed())
	if err != nil {
		return "", err
	}
	out, err := io.ReadAll(io.LimitReader(reader, 64<<10+1))
	if err != nil || len(out) > 64<<10 {
		return "", errors.New("failed to read bounded Docker output")
	}
	if code != 0 {
		return "", fmt.Errorf("nested Docker command failed (status %d): %s", code, (redact.Redactor{}).Text(string(out), 512))
	}
	return strings.TrimSpace(string(out)), nil
}

// DinD starts three independent daemons and loads the pinned OCI fixture.
func DinD(t testing.TB) (context.Context, []DinDNode) {
	t.Helper()
	return DinDWithOptions(t, DinDOptions{})
}

var (
	dindPrefix  = regexp.MustCompile(`^(cn-[a-z0-9][a-z0-9-]{0,15}|cdn-it-[a-z0-9][a-z0-9-]{0,30})-$`)
	dindRunID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
	dindImageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// DinDRunPrefix incorporates the caller's run ID without sharing resources across runs.
func DinDRunPrefix(t testing.TB, name string) string {
	t.Helper()
	id := os.Getenv("CODENAME_IT_RUN_ID")
	if id == "" {
		id = "docker"
	}
	if !dindRunID.MatchString(id) {
		t.Fatal("invalid CODENAME_IT_RUN_ID")
	}
	return "cdn-it-" + id + "-" + name + "-"
}

// ShortUnixSocketDir keeps test fixtures within sun_path even when TMPDIR or the test name is long.
func ShortUnixSocketDir(t testing.TB) string {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "cn-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("clean up Unix socket directory: %v", err)
		}
	})
	return directory
}

// DinDWithOptions provisions the shared lab with an optional name prefix and per-node socket.
func DinDWithOptions(t testing.TB, options DinDOptions) (context.Context, []DinDNode) {
	t.Helper()
	run := newLiveRun(t, "CODENAME_TEST_DIND")
	if options.Prefix != "" {
		if !dindPrefix.MatchString(options.Prefix) {
			t.Fatal("invalid DinD resource prefix")
		}
		run.name = options.Prefix + strings.TrimPrefix(run.name, runPrefix)
	}
	archive := filepath.Join(t.TempDir(), "busybox.tar")
	var socketRoot string
	if options.UnixSocket {
		socketRoot = ShortUnixSocketDir(t)
	}
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.saveBusybox(archive); err != nil {
		t.Fatal(err)
	}
	count := 3
	if options.Standalone || options.SingleNode {
		count = 1
	}
	nodes := make([]DinDNode, 0, count)
	for i := range count {
		var socketDir string
		if options.UnixSocket {
			socketDir = filepath.Join(socketRoot, strconv.Itoa(i))
			if err := os.Mkdir(socketDir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		node, err := lab.dindNode(i, archive, socketDir, options)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, node)
	}
	if directory := os.Getenv("CODENAME_CI_DIND_SAMPLE_DIR"); directory != "" {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(run.ctx), 15*time.Second)
			defer cancel()
			if err := waitReady(ctx, func(context.Context) error {
				for _, node := range nodes {
					if _, err := os.Stat(filepath.Join(directory, node.node.GetContainerID())); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Errorf("DinD resource sampling: %v", err)
			}
		})
	}
	return run.ctx, nodes
}

func (lab dockerRun) dindNode(index int, archive, socketDir string, options DinDOptions) (DinDNode, error) {
	name := fmt.Sprintf("%s-node-%d", lab.name, index)
	var networks []string
	if !options.Standalone {
		networkName := name + "-net"
		if _, err := lab.client.NetworkCreate(lab.ctx, networkName, client.NetworkCreateOptions{
			Driver: "bridge", Internal: true, Labels: lab.labels(),
		}); err != nil {
			return DinDNode{}, err
		}
		networks = []string{networkName}
	}
	volumeName, err := lab.volume(name + "-data")
	if err != nil {
		return DinDNode{}, err
	}
	const archivePath = "/run/codename-busybox.tar"
	command := []string{"dockerd", "--host=unix:///var/run/docker.sock"}
	if os.Getenv("CODENAME_CI_DIND_NATIVE") == "1" {
		// The CI volume can be backed by overlayfs. Keep the OCI store and avoid nested overlay mounts.
		command = append(command, "--storage-driver=native")
	}
	mounts := []mount.Mount{
		{Type: mount.TypeVolume, Source: volumeName, Target: "/var/lib/docker"},
		{Type: mount.TypeBind, Source: archive, Target: archivePath, ReadOnly: true},
	}
	var socket string
	if socketDir != "" {
		const target = "/run/codename-dind"
		const socketName = "docker.sock"
		command = append(command, "--host=unix://"+target+"/"+socketName, "--group="+strconv.Itoa(os.Getgid()))
		mounts = append(mounts, mount.Mount{Type: mount.TypeBind, Source: socketDir, Target: target})
		socket = filepath.Join(socketDir, socketName)
	}
	if relay := options.RelayBinary; relay != "" {
		if socketDir == "" {
			return DinDNode{}, errors.New("DinD relay requires the fixture Unix socket mount")
		}
		if err := os.Mkdir(filepath.Join(socketDir, "relay"), 0o700); err != nil {
			return DinDNode{}, err
		}
		mounts = append(mounts, mount.Mount{Type: mount.TypeBind, Source: relay, Target: "/run/codename-dind-relay", ReadOnly: true})
	}
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: name, Image: dindImage, Networks: networks,
		Cmd: command, Env: map[string]string{"DOCKER_TLS_CERTDIR": ""},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Privileged = true
			if options.Standalone {
				config.NetworkMode = "none"
			}
			config.Mounts = mounts
		},
	})
	if err != nil {
		return DinDNode{}, err
	}
	dind := DinDNode{node: node, host: lab, socket: socket, Name: name}
	if err := waitReady(lab.ctx, func(ctx context.Context) error {
		_, err := dind.Docker(ctx, "info", "--format", "{{.ID}}")
		return err
	}); err != nil {
		return DinDNode{}, err
	}
	loaded, err := dind.Docker(lab.ctx, "load", "--quiet", "--input", archivePath)
	if err != nil {
		return DinDNode{}, err
	}
	// An untagged OCI index can be loaded without appearing in the image list.
	imageID, ok := strings.CutPrefix(loaded, "Loaded image ID: ")
	if !ok || !dindImageID.MatchString(imageID) {
		return DinDNode{}, errors.New("expected one full image ID from the DinD loader")
	}

	dind.ImageID = imageID
	if options.RelayBinary != "" {
		dind.RelaySocket = filepath.Join(socketDir, "relay", "relay.sock")
	}
	return dind, nil
}

// StartHTTPRelay joins the nested application bridge; the host only contacts
// the relay over its dedicated Unix mount, separate from the Docker socket.
func (node DinDNode) StartHTTPRelay(ctx context.Context, engine *client.Client, networkName string) error {
	if node.RelaySocket == "" || networkName == "" {
		return errors.New("DinD relay requires an observed application network")
	}
	const binary = "/run/codename-dind-relay"
	relay, err := engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: "cn-fixture-http-relay",
		Config: &container.Config{
			Image: node.ImageID, Entrypoint: []string{binary}, Cmd: []string{"-test.run=^TestRelay$"},
			Env: []string{"CN_DIND_RELAY=1"}, User: strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(networkName), ReadonlyRootfs: true,
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges=true"},
			Mounts: []mount.Mount{
				{Type: mount.TypeBind, Source: binary, Target: binary, ReadOnly: true},
				{Type: mount.TypeBind, Source: "/run/codename-dind/relay", Target: "/relay"},
			},
		},
	})
	if err != nil {
		return err
	}
	_, err = engine.ContainerStart(ctx, relay.ID, client.ContainerStartOptions{})
	return err
}

// Diagnostics returns a bounded daemon log tail from this owned DinD node.
func (node DinDNode) Diagnostics(ctx context.Context) (string, error) {
	body, err := node.host.client.ContainerLogs(ctx, node.node.GetContainerID(), client.ContainerLogsOptions{
		ShowStdout: true, ShowStderr: true, Tail: "25",
	})
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(body, 8192))
	return (redact.Redactor{}).Text(string(raw), 4096), err
}

func (lab dockerRun) saveBusybox(path string) error {
	image, err := lab.client.ImageInspect(lab.ctx, OCIImage)
	if err != nil {
		if err := lab.provider.PullImage(lab.ctx, OCIImage); err != nil {
			return err
		}
		image, err = lab.client.ImageInspect(lab.ctx, OCIImage)
		if err != nil {
			return err
		}
	}
	stream, err := lab.client.ImageSave(lab.ctx, []string{image.ID})
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	archive, err := io.ReadAll(io.LimitReader(stream, maxArchive+1))
	if err != nil {
		return err
	}
	if len(archive) > maxArchive {
		return errors.New("OCI fixture exceeded archive budget")
	}
	return os.WriteFile(path, archive, 0o600)
}
