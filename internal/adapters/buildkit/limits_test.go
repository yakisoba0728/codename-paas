package buildkit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

type limitFixture struct {
	state, counter string
}

func (f limitFixture) Run(ctx context.Context, _ []byte, args ...string) (execargv.Result, error) {
	switch commandName(args) {
	case "inspect":
		if f.state == "" {
			return execargv.Result{}, errFake
		}
		return execargv.Result{Stdout: []byte(f.state)}, nil
	case "oom counter":
		return execargv.Result{Stdout: []byte(f.counter)}, nil
	case "export", "wait":
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	}
	return execargv.Result{}, errFake
}

func TestBuildExportFailureLimits(t *testing.T) {
	for _, tc := range []struct {
		name, state, counter, limit string
		size                        int
		want                        error
	}{
		{"output full", "false true", "oom_kill 3", "output", 128, ErrBuildLimit},
		{"output below limit", "false true", "oom_kill 3", "", 127, ErrBuild},
		{"OOM killed builder", "true false", "", "memory", 0, ErrBuildLimit},
		{"Docker reported a step OOM", "true true", "", "memory", 0, ErrBuildLimit},
		{"OOM killed step", "false true", "oom_kill 4", "memory", 0, ErrBuildLimit},
		{"exited without OOM", "false false", "", "", 0, ErrBuild},
		{"state unreadable", "", "", "", 128, ErrBuildInterrupted},
		{"counter unreadable", "false true", "", "", 0, ErrBuildInterrupted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := testBuild(t, new(argvFixture))
			b.docker, b.outputMax = limitFixture{tc.state, tc.counter}, 128
			stage := t.TempDir()
			if err := os.Mkdir(filepath.Join(stage, "export"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stage, "export", outputName), make([]byte, tc.size), 0o600); err != nil {
				t.Fatal(err)
			}
			session := buildSession{builder: b, stage: stage, name: "fixture", oomBaseline: new(uint64(3))}
			exportErr := errors.New("exit status 137")
			err := session.exportFailure(t.Context(), exportErr)
			if !errors.Is(err, tc.want) || !errors.Is(err, exportErr) || tc.limit != "" && !strings.Contains(err.Error(), "("+tc.limit+")") {
				t.Fatalf("export error = %v, want %v (%s)", err, tc.want, tc.limit)
			}
		})
	}
}

func TestBuildExportDeadlineAndCancellation(t *testing.T) {
	b, _ := testBuild(t, new(argvFixture))
	b.docker = limitFixture{}
	session := buildSession{builder: b, stage: t.TempDir(), name: "fixture"}
	args := []string{"exec", session.name, "buildctl", "build"}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := session.export(ctx, networkFilters{}, args); !errors.Is(err, ErrBuildLimit) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("export deadline: %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if err := session.export(ctx, networkFilters{}, args); !errors.Is(err, context.Canceled) || errors.Is(err, ErrBuildLimit) {
		t.Fatalf("export cancellation: %v", err)
	}
}

func TestArchiveDigestDistinguishesSizeAndFormat(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, outputName), []byte("bad archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size  int64
		limit bool
	}{{4, true}, {16, false}} {
		_, err := archiveDigest(t.Context(), dir, tc.size)
		if !errors.Is(err, ErrArchive) || errors.Is(err, ErrBuildLimit) != tc.limit {
			t.Fatalf("archive size %d: %v", tc.size, err)
		}
	}
}
