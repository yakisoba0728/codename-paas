//go:build integration

package testkit

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	imageID, archive, err := lab.busyboxArchive()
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

func (lab dockerRun) dindNode(index int, imageID string, archive []byte) (DinDNode, error) {
	name := fmt.Sprintf("%s-node-%d", lab.name, index)
	networkName := name + "-net"
	if _, err := lab.client.NetworkCreate(lab.ctx, networkName, client.NetworkCreateOptions{
		Driver: "bridge", Internal: true, Labels: lab.labels(),
	}); err != nil {
		return DinDNode{}, err
	}
	volumeName := name + "-data"
	volume, err := lab.client.VolumeCreate(lab.ctx, client.VolumeCreateOptions{Name: volumeName, Labels: lab.labels()})
	if err != nil {
		return DinDNode{}, err
	}
	if !lab.owns(volume.Volume.Name, volume.Volume.Labels) {
		return DinDNode{}, errors.New("DinD volume is not owned by this run")
	}
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: name, Image: dindImage, Networks: []string{networkName},
		Cmd: []string{"dockerd", "--host=unix:///var/run/docker.sock"},
		Env: map[string]string{"DOCKER_TLS_CERTDIR": ""},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Privileged = true
			config.Mounts = []mount.Mount{{Type: mount.TypeVolume, Source: volumeName, Target: "/var/lib/docker"}}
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
	return dind, lab.loadBusybox(dind, archive)
}

func (lab dockerRun) loadBusybox(node DinDNode, image []byte) error {
	const filename = "codename-busybox.tar"
	var archive bytes.Buffer
	tarball := tar.NewWriter(&archive)
	if err := tarball.WriteHeader(&tar.Header{Name: filename, Size: int64(len(image)), Mode: 0o600}); err != nil {
		return err
	}
	if _, err := tarball.Write(image); err != nil {
		return err
	}
	if err := tarball.Close(); err != nil {
		return err
	}
	if _, err := lab.client.CopyToContainer(lab.ctx, node.node.GetContainerID(), client.CopyToContainerOptions{
		DestinationPath: "/tmp", Content: &archive,
	}); err != nil {
		return err
	}
	_, err := node.Docker(lab.ctx, "load", "--input", "/tmp/"+filename)
	return err
}

func (lab dockerRun) busyboxArchive() (string, []byte, error) {
	image, err := lab.client.ImageInspect(lab.ctx, busyboxImage)
	if err != nil {
		if err := lab.provider.PullImage(lab.ctx, busyboxImage); err != nil {
			return "", nil, err
		}
		image, err = lab.client.ImageInspect(lab.ctx, busyboxImage)
		if err != nil {
			return "", nil, err
		}
	}
	stream, err := lab.client.ImageSave(lab.ctx, []string{image.ID})
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = stream.Close() }()
	archive, err := io.ReadAll(io.LimitReader(stream, maxArchive+1))
	if err != nil {
		return "", nil, err
	}
	if len(archive) > maxArchive {
		return "", nil, errors.New("OCI fixture exceeded archive budget")
	}
	return image.ID, archive, nil
}
