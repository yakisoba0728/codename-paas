package buildkit

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

type preflightDocker struct {
	runs   [][]string
	stderr string
}

func (f *preflightDocker) Run(_ context.Context, _ []byte, args ...string) (execargv.Result, error) {
	f.runs = append(f.runs, args)
	if f.stderr != "" {
		return execargv.Result{Stderr: []byte(f.stderr)}, execargv.ErrRun
	}
	return execargv.Result{}, nil
}

func TestPreflightRunsRootlessKitLikeTheBuildContainer(t *testing.T) {
	const denied = "[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: permission denied"
	for _, tc := range []struct {
		name, missing, stderr string
		setting               []byte
		readErr               error
		want, reject          []string
	}{
		{name: "ready"},
		{name: "BuildKit image missing", missing: Image,
			want: []string{"docker --host=unix:///var/run/docker.sock pull " + Image}, reject: []string{"daemon detail", NetworkImage}},
		{name: "helper image missing", missing: NetworkImage,
			want: []string{"docker --host=unix:///var/run/docker.sock pull " + NetworkImage}, reject: []string{"daemon detail"}},
		{name: "restricted user namespaces", stderr: denied, setting: []byte("1\n"),
			want: []string{"sudo sysctl -w " + usernsRestriction + "=0", "AppArmor", "/proc/self/exe: permission denied"}},
		{name: "other rootlesskit failure", stderr: denied, setting: []byte("0\n"),
			want: []string{"rootlesskit을 실행하지 못했습니다", "permission denied"}, reject: []string{"sysctl -w"}},
		{name: "setting unreadable", stderr: denied, readErr: os.ErrPermission,
			want: []string{"rootlesskit을 실행하지 못했습니다"}, reject: []string{"sysctl -w"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder, _ := testBuild(t, new(argvFixture))
			docker := &preflightDocker{stderr: tc.stderr}
			builder.docker = docker
			builder.imageExists = func(_ context.Context, image string) error {
				if image == tc.missing {
					return errors.New("daemon detail")
				}
				return nil
			}
			err := builder.preflight(t.Context(), func(path string) ([]byte, error) {
				if path != "/proc/sys/kernel/apparmor_restrict_unprivileged_userns" {
					t.Fatalf("unexpected setting %q", path)
				}
				return tc.setting, tc.readErr
			})
			checkGuidance(t, err, tc.want, tc.reject)
			if tc.missing != "" {
				if len(docker.runs) != 0 {
					t.Fatalf("rootlesskit ran without its images: %v", docker.runs)
				}
				return
			}
			want := append([]string{"run", "--rm", "--pull=never", "--network=none", "--entrypoint=rootlesskit", Image, "true"}, rootlessArgs...)
			if len(docker.runs) != 1 || slices.ContainsFunc(want, func(arg string) bool { return !slices.Contains(docker.runs[0], arg) }) {
				t.Fatalf("rootlesskit check %v, want arguments %v", docker.runs, want)
			}
		})
	}
}

func checkGuidance(t *testing.T, err error, want, reject []string) {
	t.Helper()
	if (err == nil) != (len(want) == 0) {
		t.Fatalf("preflight = %v", err)
	}
	for _, text := range want {
		if !strings.Contains(err.Error(), text) {
			t.Fatalf("preflight guidance %q lacks %q", err, text)
		}
	}
	for _, text := range reject {
		if strings.Contains(err.Error(), text) {
			t.Fatalf("preflight guidance %q contains %q", err, text)
		}
	}
}

func TestRecoveryStopsBeforeJournalWhenPreflightFails(t *testing.T) {
	builder, _ := testBuild(t, new(argvFixture))
	builder.managed = true
	builder.imageExists = func(context.Context, string) error { return errors.New("missing") }
	err := builder.Recover(t.Context(), func(context.Context) error {
		t.Fatal("journal closed before builder prerequisites")
		return nil
	})
	if !errors.Is(err, ErrIsolationHeld) || !strings.Contains(err.Error(), "빌더 사전 점검 실패") || builder.isolation.recovered {
		t.Fatalf("preflight failure did not stop recovery: %v", err)
	}
}
