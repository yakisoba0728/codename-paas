//go:build integration

package testkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/codename-dev/codename/internal/platform/redact"
)

const (
	dindImage    = "docker.io/library/docker:29.10.1-dind@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679"
	busyboxImage = "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	maxArchive   = 32 << 20
)

// DinDNode exposes only the Docker CLI inside its private daemon container.
type DinDNode struct {
	node    testcontainers.Container
	Name    string
	ImageID string
}

// Docker runs Docker argv inside this node, using its Unix socket.
func (node DinDNode) Docker(ctx context.Context, args ...string) (string, error) {
	code, reader, err := node.node.Exec(ctx, append([]string{"docker", "--host=unix:///var/run/docker.sock"}, args...), tcexec.Multiplexed())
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
	run := newLiveRun(t, "CODENAME_TEST_DIND")
	archive := filepath.Join(t.TempDir(), "busybox.tar")
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	imageID, err := lab.saveBusybox(archive)
	if err != nil {
		t.Fatal(err)
	}
	nodes := make([]DinDNode, 0, 3)
	for i := range 3 {
		node, err := lab.dindNode(i, imageID, archive)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, node)
	}
	return run.ctx, nodes
}

func (lab dockerRun) dindNode(index int, imageID string, archive string) (DinDNode, error) {
	name := fmt.Sprintf("%s-node-%d", lab.name, index)
	networkName := name + "-net"
	if _, err := lab.client.NetworkCreate(lab.ctx, networkName, client.NetworkCreateOptions{
		Driver: "bridge", Internal: true, Labels: lab.labels(),
	}); err != nil {
		return DinDNode{}, err
	}
	volumeName, err := lab.volume(name + "-data")
	if err != nil {
		return DinDNode{}, err
	}
	const archivePath = "/run/codename-busybox.tar"
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: name, Image: dindImage, Networks: []string{networkName},
		Cmd: []string{"dockerd", "--host=unix:///var/run/docker.sock"},
		Env: map[string]string{"DOCKER_TLS_CERTDIR": ""},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Privileged = true
			config.Mounts = []mount.Mount{
				{Type: mount.TypeVolume, Source: volumeName, Target: "/var/lib/docker"},
				{Type: mount.TypeBind, Source: archive, Target: archivePath, ReadOnly: true},
			}
		},
	})
	if err != nil {
		return DinDNode{}, err
	}
	dind := DinDNode{node: node, Name: name, ImageID: imageID}
	if err := waitReady(lab.ctx, func(ctx context.Context) error {
		_, err := dind.Docker(ctx, "info", "--format", "{{.ID}}")
		return err
	}); err != nil {
		return DinDNode{}, err
	}
	_, err = dind.Docker(lab.ctx, "load", "--input", archivePath)
	return dind, err
}

func (lab dockerRun) saveBusybox(path string) (string, error) {
	image, err := lab.client.ImageInspect(lab.ctx, busyboxImage)
	if err != nil {
		if err := lab.provider.PullImage(lab.ctx, busyboxImage); err != nil {
			return "", err
		}
		image, err = lab.client.ImageInspect(lab.ctx, busyboxImage)
		if err != nil {
			return "", err
		}
	}
	stream, err := lab.client.ImageSave(lab.ctx, []string{image.ID})
	if err != nil {
		return "", err
	}
	defer func() { _ = stream.Close() }()
	archive, err := io.ReadAll(io.LimitReader(stream, maxArchive+1))
	if err != nil {
		return "", err
	}
	if len(archive) > maxArchive {
		return "", errors.New("OCI fixture exceeded archive budget")
	}
	return image.ID, os.WriteFile(path, archive, 0o600)
}
