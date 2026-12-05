//go:build integration

package testkit

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
)

const localDocker = "unix:///var/run/docker.sock"

type dockerRun struct {
	liveRun
	client   *client.Client
	provider *testcontainers.DockerProvider
}

func newDockerRun(run liveRun) (dockerRun, error) {
	config := testcontainers.ReadConfig().Config
	if !config.RyukDisabled || !localDockerConfig(config.Host) || !localDockerConfig(config.TestcontainersHost) ||
		!localDockerConfig(os.Getenv("DOCKER_HOST")) ||
		os.Getenv("TESTCONTAINERS_HOST_OVERRIDE") != "" {
		return dockerRun{}, errors.New("local Docker with TESTCONTAINERS_RYUK_DISABLED=true required")
	}
	docker, err := client.New(client.WithHost(localDocker))
	if err != nil {
		return dockerRun{}, err
	}
	run.t.Cleanup(func() { _ = docker.Close() })
	if _, err := docker.Ping(run.ctx, client.PingOptions{}); err != nil {
		return dockerRun{}, err
	}
	provider, err := testcontainers.NewDockerProvider()
	if err != nil {
		return dockerRun{}, err
	}
	if err := provider.Close(); err != nil {
		return dockerRun{}, err
	}
	provider.SetClient(docker)
	lab := dockerRun{liveRun: run, client: docker, provider: provider}
	run.cleanup(lab.removeResources)
	return lab, nil
}

func localDockerConfig(host string) bool { return host == "" || host == localDocker }

func (lab dockerRun) removeResources(ctx context.Context) error {
	filters := make(client.Filters)
	filters = filters.Add("label", runLabel+"="+lab.name)
	var err error
	for range 3 {
		err = lab.removeResourcesOnce(ctx, filters)
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return err
}

func (lab dockerRun) removeResourcesOnce(ctx context.Context, filters client.Filters) error {
	containers, stopContainers := context.WithTimeout(ctx, 20*time.Second)
	containerErr := lab.removeContainers(containers, filters)
	stopContainers()
	remaining, stopRemaining := context.WithTimeout(ctx, 8*time.Second)
	defer stopRemaining()
	return errors.Join(containerErr, lab.removeNetworks(remaining, filters), lab.removeVolumes(remaining, filters))
}

func (lab dockerRun) owns(name string, labels map[string]string) bool {
	return strings.HasPrefix(name, lab.name+"-") && labels[runLabel] == lab.name
}

func (lab dockerRun) removeContainers(ctx context.Context, filters client.Filters) error {
	list, err := lab.client.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filters})
	if err != nil {
		return err
	}
	var result error
	for _, item := range list.Items {
		owned := slices.ContainsFunc(item.Names, func(name string) bool {
			return lab.owns(strings.TrimPrefix(name, "/"), item.Labels)
		})
		if owned {
			_, err := lab.client.ContainerRemove(ctx, item.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
			result = errors.Join(result, err)
		}
	}
	return result
}

func (lab dockerRun) removeNetworks(ctx context.Context, filters client.Filters) error {
	list, err := lab.client.NetworkList(ctx, client.NetworkListOptions{Filters: filters})
	if err != nil {
		return err
	}
	var result error
	for _, item := range list.Items {
		if lab.owns(item.Name, item.Labels) {
			_, err := lab.client.NetworkRemove(ctx, item.ID, client.NetworkRemoveOptions{})
			result = errors.Join(result, err)
		}
	}
	return result
}

func (lab dockerRun) removeVolumes(ctx context.Context, filters client.Filters) error {
	list, err := lab.client.VolumeList(ctx, client.VolumeListOptions{Filters: filters})
	if err != nil {
		return err
	}
	var result error
	for _, item := range list.Items {
		if lab.owns(item.Name, item.Labels) {
			_, err := lab.client.VolumeRemove(ctx, item.Name, client.VolumeRemoveOptions{})
			result = errors.Join(result, err)
		}
	}
	return result
}

func (lab dockerRun) start(request testcontainers.ContainerRequest) (testcontainers.Container, error) {
	labels := maps.Clone(request.Labels)
	if labels == nil {
		labels = make(map[string]string)
	}
	maps.Copy(labels, lab.labels())
	request.Labels = labels
	node, err := lab.provider.CreateContainer(lab.ctx, request)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", request.Name, err)
	}
	if err := node.Start(lab.ctx); err != nil {
		return nil, fmt.Errorf("start %s: %w", request.Name, err)
	}
	return node, nil
}

func (lab dockerRun) labels() map[string]string {
	labels := execargv.FixtureDockerLabels()
	maps.Copy(labels, lab.liveRun.labels())
	return labels
}

// anonymousVolume labels a mount that Docker removes with its container.
func (lab dockerRun) anonymousVolume(target string) mount.Mount {
	return mount.Mount{
		Type: mount.TypeVolume, Target: target,
		VolumeOptions: &mount.VolumeOptions{Labels: lab.labels()},
	}
}

func (lab dockerRun) volume(name string) (string, error) {
	volume, err := lab.client.VolumeCreate(lab.ctx, client.VolumeCreateOptions{Name: name, Labels: lab.labels()})
	if err != nil {
		return "", err
	}
	if !lab.owns(volume.Volume.Name, volume.Volume.Labels) {
		return "", errors.New("Docker volume is not owned by this run")
	}
	return volume.Volume.Name, nil
}
