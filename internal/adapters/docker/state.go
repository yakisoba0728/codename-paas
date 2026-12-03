package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type resourceFence struct {
	Applied          runtime.AppliedResource
	Resource         work.ResourceRef
	Owner            map[string]string
	Retired          []work.ID
	RetiredInstances []revisionInstance
}

type revisionInstance struct {
	Revision work.ID
	Ordinal  uint64
}

func stateDirectory(socket string) (string, error) {
	config := os.Getenv("STATE_DIRECTORY")
	if config == "" {
		userConfig, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		config = filepath.Join(userConfig, "codename")
	}
	if !filepath.IsAbs(config) {
		return "", policy()
	}
	path, err := filepath.EvalSymlinks(socket)
	if errors.Is(err, os.ErrNotExist) {
		path = filepath.Clean(socket)
	} else if err != nil {
		return "", err
	}
	sum := work.Digest(sha256.Sum256([]byte(path)))
	return filepath.Join(config, "docker", sum.String()), nil
}

// Serializing through the filesystem keeps a second local agent process out of
// the writer transition while the first process inspects, stops and starts it.
func (e *Executor) lock(ctx context.Context) (*os.Root, io.Closer, error) {
	if err := os.MkdirAll(e.stateDir, 0o700); err != nil {
		return nil, nil, unknown(ctx)
	}
	root, err := os.OpenRoot(e.stateDir)
	if err != nil {
		return nil, nil, unknown(ctx)
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, nil, unknown(ctx)
	}
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm() != 0o700 || !validate.OwnedByRootOrUser(info) {
		_ = dir.Close()
		_ = root.Close()
		return nil, nil, policy()
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return root, dir, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			break
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	_ = dir.Close()
	_ = root.Close()
	return nil, nil, unknown(ctx)
}

func (e *Executor) fencePath(resource work.ID) string {
	return strings.Join([]string{e.installation.String(), e.target.TargetID.String(), resource.String()}, "-") + ".json"
}

func (e *Executor) readFence(root *os.Root, id work.ID) (resourceFence, error) {
	file, info, err := validate.OpenRegular(root, e.fencePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return resourceFence{}, nil
	}
	if err != nil {
		return resourceFence{}, errcode.WORK002
	}
	defer func() { _ = file.Close() }()
	const maxFenceSize = 64 * 1024
	if info.Mode().Perm() != 0o600 || !validate.OwnedByRootOrUser(info) || info.Size() > maxFenceSize {
		return resourceFence{}, errcode.WORK002
	}
	var fence resourceFence
	if err := json.NewDecoder(io.LimitReader(file, maxFenceSize)).Decode(&fence); err != nil ||
		!runtime.ValidResource(fence.Resource) || fence.Resource.ID != id {
		return resourceFence{}, errcode.WORK002
	}
	return fence, nil
}

func (e *Executor) recordFence(root *os.Root, input runtime.ResolvedPlacement) error {
	stamp, err := e.readFence(root, input.Resource.ID)
	if err != nil {
		return err
	}
	next := input.Resource
	instance := revisionInstance{input.RevisionID, input.RestartOrdinal}
	expected := resourceLabels(input)
	if stamp.Resource.ID != (work.ID{}) && !labelsMatch(stamp.Owner, expected) {
		return conflict()
	}
	if stamp.Resource.Generation > next.Generation || stamp.Resource.Fence > next.Fence {
		return errcode.AGENT003
	}
	if stamp.Resource != next {
		stamp = resourceFence{Resource: next, Owner: expected, Applied: stamp.Applied}
	} else if slices.Contains(stamp.RetiredInstances, instance) ||
		(instance.Ordinal == 0 && slices.Contains(stamp.Retired, instance.Revision)) {
		if input.Docker.Operation == runtime.DockerEnsure {
			return errcode.AGENT003
		}
		return nil
	} else if input.Docker.Operation == runtime.DockerEnsure {
		return nil
	}
	if input.Docker.Operation == runtime.DockerRetire {
		stamp.RetiredInstances = append(stamp.RetiredInstances, instance)
	}
	if err := writeFence(root, e.fencePath(next.ID), stamp); err != nil {
		return errcode.WORK002
	}
	return nil
}

func writeFence(root *os.Root, name string, stamp resourceFence) error {
	tmp := ".fence-" + rand.Text()
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	if err := errors.Join(json.NewEncoder(file).Encode(stamp), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (e *Executor) recordApplied(root *os.Root, input runtime.ResolvedPlacement, envelope runtime.VerifiedEnvelope) error {
	record, err := e.readFence(root, input.Resource.ID)
	if err != nil {
		return err
	}
	revision, ordinal := record.Applied.RevisionID, record.Applied.RestartOrdinal
	if input.Docker.Operation == runtime.DockerEnsure {
		revision, ordinal = input.RevisionID, input.RestartOrdinal
	} else if revision == input.RevisionID && ordinal == input.RestartOrdinal {
		revision, ordinal = work.ID{}, 0
	}
	key := envelope.Key()
	applied := runtime.AppliedResource{
		Generation: input.Resource.Generation, RevisionID: revision, RestartOrdinal: ordinal,
		OperationID: key.OperationID, Step: key.Step, WorkDigest: envelope.Digest(),
	}
	if record.Applied == applied {
		return nil
	}
	record.Applied = applied
	if err := writeFence(root, e.fencePath(input.Resource.ID), record); err != nil {
		return errcode.WORK002
	}
	return nil
}

const linuxTmpfsMagic = 0x01021994

func isConnectorTmpfs(path string) bool {
	var fs syscall.Statfs_t
	return syscall.Statfs(path, &fs) == nil && fs.Type == linuxTmpfsMagic
}

func checkConnectorDirectory(path string) error {
	var stat syscall.Stat_t
	if !isConnectorTmpfs(path) ||
		syscall.Lstat(path, &stat) != nil || stat.Mode&(syscall.S_IFMT|0o777) != syscall.S_IFDIR|0o700 ||
		int64(stat.Uid) != int64(os.Geteuid()) {
		return errcode.REQ006
	}
	return nil
}
