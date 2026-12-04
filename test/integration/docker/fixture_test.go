//go:build integration

package docker_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const fixtureRepo = "example.invalid/cn-r3a-fixture"

func loadFixture(t *testing.T, ctx context.Context, nodes [3]node, baseImage string, health ...*container.HealthConfig) work.Digest {
	t.Helper()
	return loadFixtureNodes(t, ctx, nodes[:], baseImage, health...)
}

func loadFixtureNodes(t *testing.T, ctx context.Context, nodes []node, baseImage string, health ...*container.HealthConfig) work.Digest {
	t.Helper()
	image := &container.Config{Cmd: []string{"/bin/httpd", "-f", "-p", "8080", "-h", "/data"}}
	if len(health) == 1 {
		image.Healthcheck = health[0]
	}
	return loadFixtureArchive(t, ctx, nodes, saveFixture(t, ctx, nodes[0].engine, baseImage, image))
}

func loadFixtureArchive(t *testing.T, ctx context.Context, nodes []node, archive []byte) work.Digest {
	t.Helper()
	digest := archiveDigest(t, archive)
	ref := fixtureRepo + "@sha256:" + digest.String()
	for _, n := range nodes {
		load := must(n.engine.ImageLoad(ctx, bytes.NewReader(archive)))
		_, err := io.Copy(io.Discard, io.LimitReader(load, 65536))
		closeErr := load.Close()
		check(t, err)
		check(t, closeErr)
		image := must(n.engine.ImageInspect(ctx, ref))
		if !slices.Contains(image.RepoDigests, ref) {
			t.Fatalf("노드 OCI digest 불일치: %v", image.RepoDigests)
		}
	}
	return digest
}

func saveFixture(t *testing.T, ctx context.Context, engine *client.Client, baseImage string, config *container.Config) []byte {
	t.Helper()
	seed := must(engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: "cn-r3a-fixture-seed", Image: baseImage,
		HostConfig: &container.HostConfig{NetworkMode: "none"},
	}))
	must(engine.CopyToContainer(ctx, seed.ID, client.CopyToContainerOptions{
		DestinationPath: "/", Content: staticFixture(t), CopyUIDGID: true,
	}))
	tag := fixtureRepo + ":fixture"
	must(engine.ContainerCommit(ctx, seed.ID, client.ContainerCommitOptions{
		Reference: tag, Config: config,
	}))
	must(engine.ContainerRemove(ctx, seed.ID, client.ContainerRemoveOptions{}))
	export := must(engine.ImageSave(ctx, []string{tag}))
	const maxArchive = 16 << 20
	archive, err := io.ReadAll(io.LimitReader(export, maxArchive+1))
	closeErr := export.Close()
	check(t, err)
	check(t, closeErr)
	if len(archive) > maxArchive {
		t.Fatal("OCI 픽스처가 크기 한도를 초과함")
	}
	return archive
}

func staticFixture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var files bytes.Buffer
	writer := tar.NewWriter(&files)
	check(t, writer.WriteHeader(&tar.Header{Name: "data/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 10000, Gid: 10000}))
	check(t, writer.WriteHeader(&tar.Header{
		Name: "data/index.html", Mode: 0o644, Size: int64(len(fixtureBody)), Uid: 10000, Gid: 10000,
	}))
	must(io.WriteString(writer, fixtureBody))
	check(t, writer.Close())
	return &files
}

func archiveDigest(t *testing.T, archive []byte) work.Digest {
	t.Helper()
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := reader.Next()
		if err != nil {
			t.Fatalf("OCI archive의 index.json 읽기: %v", err)
		}
		if header.Name == "index.json" {
			return manifestDigest(t, reader)
		}
	}
}

func manifestDigest(t *testing.T, reader io.Reader) work.Digest {
	t.Helper()
	var index struct {
		Manifests []struct{ Digest string }
	}
	check(t, json.NewDecoder(io.LimitReader(reader, 65536)).Decode(&index))
	if len(index.Manifests) != 1 {
		t.Fatal("OCI 픽스처의 매니페스트가 하나가 아님")
	}
	sum, ok := strings.CutPrefix(index.Manifests[0].Digest, "sha256:")
	decoded, err := hex.DecodeString(sum)
	if !ok || err != nil || len(decoded) != len(work.Digest{}) {
		t.Fatal("OCI 픽스처의 매니페스트 digest 형식 오류")
	}
	return work.Digest(decoded)
}
