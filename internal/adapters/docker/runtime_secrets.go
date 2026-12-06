package docker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const (
	secretWrapperLabel = "codename.example/secret-wrapper"
	secretBindingLabel = "codename.example/secret-bindings"
	wrapperSeedDir     = "/cn-entrypoint"
)

func secretBindingDigest(refs []work.RuntimeSecret) string {
	raw, _ := json.Marshal(refs)
	return work.Digest(sha256.Sum256(raw)).String()
}

func matchesSecretBindings(item container.InspectResponse, input runtime.ResolvedPlacement) bool {
	if len(input.Docker.Secrets) == 0 {
		return item.Config.Labels[secretBindingLabel] == "" && item.Config.Labels[secretWrapperLabel] == ""
	}
	return item.Config.Labels[secretBindingLabel] == secretBindingDigest(input.Docker.Secrets) &&
		item.Config.Labels[secretWrapperLabel] == "true"
}

func matchesRuntimeSecretValues(refs []work.RuntimeSecret, values []runtime.DockerSecretValue) bool {
	if len(refs) != len(values) {
		return false
	}
	for i, ref := range refs {
		if values[i].Ref != ref || values[i].Value == (secretvalue.Value{}) {
			return false
		}
	}
	return true
}

func (e *Executor) configureSecretWorkload(ctx context.Context, input runtime.ResolvedPlacement, options *client.ContainerCreateOptions) error {
	if len(input.Docker.Secrets) == 0 {
		return nil
	}
	image, err := e.engine.ImageInspect(ctx, options.Image)
	if err != nil || image.Config == nil {
		return unknown(ctx)
	}
	command := slices.Concat(image.Config.Entrypoint, image.Config.Cmd)
	if len(command) == 0 || command[0] == "" {
		return policy()
	}
	if err := e.installSecretWrapper(ctx, input, options.Image); err != nil {
		return err
	}
	entry := []string{runtime.WorkloadEntrypoint, "docker-entrypoint"}
	for _, ref := range input.Docker.Secrets {
		// Docker treats a bare key as an unset of an inherited image variable.
		options.Config.Env = append(options.Config.Env, ref.Key)
		if ref.Compat {
			entry = append(entry, "+"+ref.Key)
			options.Config.Env = append(options.Config.Env, ref.Key+"_FILE")
		} else {
			entry = append(entry, "-"+ref.Key)
			options.Config.Env = append(options.Config.Env, ref.Key+"_FILE="+runtime.WorkloadSecretDir+"/"+ref.Key)
		}
	}
	options.Config.Entrypoint = append(entry, "--")
	options.Config.Cmd = command
	options.Config.OpenStdin = true
	options.Config.StdinOnce = true
	options.HostConfig.Init = new(true)
	options.HostConfig.Tmpfs = map[string]string{runtime.WorkloadSecretDir: "nosuid,nodev,noexec,mode=0700,size=64m,uid=" +
		strconv.Itoa(runtime.WorkloadUID) + ",gid=" + strconv.Itoa(runtime.WorkloadGID)}
	options.HostConfig.Mounts = append(options.HostConfig.Mounts, mount.Mount{
		Type: mount.TypeVolume, Source: secretWrapperName(input), Target: runtime.WorkloadEntrypoint, ReadOnly: true,
		VolumeOptions: &mount.VolumeOptions{NoCopy: true, Subpath: path.Base(runtime.WorkloadEntrypoint)},
	})
	return nil
}

func secretWrapperName(input runtime.ResolvedPlacement) string {
	return containerName(input) + "-entrypoint"
}

func secretWrapperLabels(input runtime.ResolvedPlacement) map[string]string {
	labels := resourceLabels(input)
	labels[revisionLabel] = input.RevisionID.String()
	labels[secretWrapperLabel] = "true"
	return labels
}

func (e *Executor) installSecretWrapper(ctx context.Context, input runtime.ResolvedPlacement, image string) error {
	name, labels := secretWrapperName(input), secretWrapperLabels(input)
	result, err := e.engine.VolumeCreate(ctx, client.VolumeCreateOptions{Name: name, Driver: "local", Labels: labels})
	if err != nil {
		return unknown(ctx)
	}
	if v := result.Volume; v.Name != name || v.Driver != "local" || v.Scope != "local" ||
		len(v.Options) != 0 || !labelsMatch(v.Labels, labels) {
		return conflict()
	}
	seed, err := e.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name + "-seed", Image: image, Config: &container.Config{Labels: labels, Entrypoint: []string{"/dev/null"}},
		HostConfig: &container.HostConfig{NetworkMode: "none", ReadonlyRootfs: true, CapDrop: []string{"ALL"},
			Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: name, Target: wrapperSeedDir,
				VolumeOptions: &mount.VolumeOptions{NoCopy: true}}}},
	})
	if err != nil || seed.ID == "" {
		return unknown(ctx)
	}
	copyErr := e.copySecretWrapper(ctx, seed.ID)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	_, err = e.engine.ContainerRemove(cleanup, seed.ID, client.ContainerRemoveOptions{})
	if err := removal(cleanup, err); err != nil {
		return err
	}
	if copyErr != nil {
		_ = e.removeSecretWrapper(cleanup, input)
	}
	return copyErr
}

func (e *Executor) copySecretWrapper(ctx context.Context, id string) error {
	executable, err := os.Executable()
	if err != nil {
		return policy()
	}
	if err := e.copyRuntimeBinary(ctx, id, executable, wrapperSeedDir, path.Base(runtime.WorkloadEntrypoint)); err != nil {
		return unknown(ctx)
	}
	return nil
}

func (e *Executor) removeSecretWrapper(ctx context.Context, input runtime.ResolvedPlacement) error {
	name := secretWrapperName(input)
	result, err := e.engine.VolumeInspect(ctx, name, client.VolumeInspectOptions{})
	if errdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return removal(ctx, err)
	}
	volume := result.Volume
	if volume.Name != name || volume.Driver != "local" || volume.Scope != "local" ||
		len(volume.Options) != 0 || !labelsMatch(volume.Labels, secretWrapperLabels(input)) {
		return conflict()
	}
	_, err = e.engine.VolumeRemove(ctx, name, client.VolumeRemoveOptions{})
	if errdefs.IsNotFound(err) {
		return nil
	}
	return removal(ctx, err)
}

func (e *Executor) startWorkload(ctx context.Context, id string, values []runtime.DockerSecretValue) error {
	if len(values) == 0 {
		if _, err := e.engine.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
			return unknown(ctx)
		}
		return nil
	}
	attach, err := e.engine.ContainerAttach(ctx, id, client.ContainerAttachOptions{Stdin: true, Stream: true})
	if err != nil {
		return unknown(ctx)
	}
	defer attach.Close()
	stop := context.AfterFunc(ctx, attach.Close)
	defer stop()
	if _, err := e.engine.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return unknown(ctx)
	}
	for _, item := range values {
		if err := item.Value.Reveal(func(raw []byte) error { return writeSecretFrame(attach.Conn, raw) }); err != nil {
			return unknown(ctx)
		}
	}
	if attach.CloseWrite() != nil {
		return unknown(ctx)
	}
	return nil
}

func writeSecretFrame(writer io.Writer, raw []byte) error {
	size := len(raw)
	if size == 0 || size > work.MaxRuntimeSecretSize {
		return policy()
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(size))
	if _, err := writer.Write(header[:]); err != nil {
		return err
	}
	_, err := writer.Write(raw)
	return err
}
