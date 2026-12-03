//go:build integration

package rollout_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const repository = "example.invalid/cn-r4b-fixture"

func image(t *testing.T, ctx context.Context, nodes []node, version byte) releases.Revision {
	t.Helper()
	engine := nodes[0].engine
	name := nodes[0].lab.Name + "-seed"
	seed := must(engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name, Image: nodes[0].lab.ImageID, HostConfig: &container.HostConfig{NetworkMode: "none"},
	}))
	defer func() { must(engine.ContainerRemove(ctx, seed.ID, client.ContainerRemoveOptions{})) }()
	var files bytes.Buffer
	tarWriter := tar.NewWriter(&files)
	body := revisionBody(work.ID{version})
	check(t, tarWriter.WriteHeader(&tar.Header{Name: "srv/", Typeflag: tar.TypeDir, Mode: 0o755}))
	check(t, tarWriter.WriteHeader(&tar.Header{Name: "srv/index.html", Mode: 0o644, Size: int64(len(body))}))
	must(io.WriteString(tarWriter, body))
	check(t, tarWriter.Close())
	must(engine.CopyToContainer(ctx, seed.ID, client.CopyToContainerOptions{DestinationPath: "/", Content: &files}))
	tag := repository + ":v" + string('0'+rune(version))
	must(engine.ContainerCommit(ctx, seed.ID, client.ContainerCommitOptions{
		Reference: tag, Config: &container.Config{Cmd: []string{"/bin/httpd", "-f", "-p", "8080", "-h", "/srv"}},
	}))
	export := must(engine.ImageSave(ctx, []string{tag}))
	archive := bounded(t, export, 16<<20)
	digest := manifestDigest(t, archive)
	for _, n := range nodes {
		load := must(n.engine.ImageLoad(ctx, bytes.NewReader(archive)))
		_ = bounded(t, load, 65536)
		must(n.engine.ImageInspect(ctx, repository+"@sha256:"+digest.String()))
	}
	return releases.Revision{ID: work.ID{version}, Digest: digest}
}

func bounded(t *testing.T, source io.ReadCloser, limit int64) []byte {
	t.Helper()
	data, readErr := io.ReadAll(io.LimitReader(source, limit+1))
	check(t, errors.Join(readErr, source.Close()))
	if int64(len(data)) > limit {
		t.Fatal("픽스처 응답 크기 한도 초과")
	}
	return data
}

func manifestDigest(t *testing.T, archive []byte) work.Digest {
	t.Helper()
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header := must(reader.Next())
		if header.Name != "index.json" {
			continue
		}
		var index struct{ Manifests []struct{ Digest string } }
		check(t, json.NewDecoder(io.LimitReader(reader, 65536)).Decode(&index))
		if len(index.Manifests) != 1 {
			t.Fatal("OCI 매니페스트가 하나가 아님")
		}
		digest := must(hex.DecodeString(strings.TrimPrefix(index.Manifests[0].Digest, "sha256:")))
		if len(digest) != len(work.Digest{}) {
			t.Fatal("잘못된 OCI digest 길이")
		}
		return work.Digest(digest)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
