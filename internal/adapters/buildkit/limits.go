package buildkit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func buildLimit(kind string) error {
	return fmt.Errorf("%w (%s)", ErrBuildLimit, kind)
}

func (session buildSession) oomKills(ctx context.Context) (uint64, error) {
	bounded, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	output, err := session.docker(bounded, nil, "exec", session.name, "/bin/cat", "/sys/fs/cgroup/memory.events")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(output, "\n") {
		if count, ok := strings.CutPrefix(line, "oom_kill "); ok {
			return strconv.ParseUint(count, 10, 64)
		}
	}
	return 0, errors.New("builder cgroup OOM counter unavailable")
}

func (session buildSession) exportFailure(ctx context.Context, exportErr error) (failure error) {
	defer func() {
		// A cause classified from the container state keeps the export output.
		if !errors.Is(failure, exportErr) {
			failure = errors.Join(failure, exportErr)
		}
	}()
	bounded, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	state, err := session.docker(bounded, nil, "inspect", "--format", "{{.State.OOMKilled}} {{.State.Running}}", session.name)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch state {
	case "true false":
		return fmt.Errorf("%w: build container was OOM-killed", buildLimit("memory"))
	case "true true":
		return fmt.Errorf("%w: Docker reported an OOM kill inside the running build container", buildLimit("memory"))
	case "false true":
		counter, err := session.oomKills(bounded)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || session.oomBaseline == nil {
			return errors.Join(ErrBuildInterrupted, errors.New("builder cgroup OOM observation unavailable"), err)
		}
		if counter > *session.oomBaseline {
			return fmt.Errorf("%w: cgroup OOM kill count increased", buildLimit("memory"))
		}
	case "false false":
	default:
		return errors.Join(ErrBuildInterrupted, errors.New("builder container state unavailable"), err)
	}
	info, err := os.Lstat(filepath.Join(session.stage, "export", outputName))
	if err == nil && info.Mode().IsRegular() && info.Size() >= session.builder.outputMax {
		return buildLimit("output")
	}
	return sessionError("export", exportErr)
}
