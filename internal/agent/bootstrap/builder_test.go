package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestBuilderRoleStartsWithAdmissionHeld(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := RuntimeConfig{
		Role: work.RoleBuilder, Target: work.TargetRef{Kind: work.RuntimeDocker},
		DockerSocket: "/var/run/docker.sock",
		Builder: &BuilderRuntimeConfig{DockerPath: "/usr/bin/true", ArtifactDir: dir,
			Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"),
				Protected: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}}},
	}
	components, err := OpenRuntime(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	if components.builder == nil || !errors.Is(components.builder.CheckAdmission(t.Context()), buildkit.ErrIsolationHeld) {
		t.Fatal("빌더 역할의 기동 보류가 적용되지 않음")
	}
	hello := new(workcodec.Hello)
	bind, action := sessionAction(config, hello, nil)
	if bind == nil || action != work.ActionRunBuild || len(hello.Roles) != 1 || hello.Roles[0] != workcodec.BuilderRole {
		t.Fatalf("빌더 역할의 작업 바인딩 불일치: %v, %v", action, hello)
	}
	_, err = components.Executor.Observe(t.Context(), config.Target, work.ResourceRef{})
	if !errors.Is(err, runtime.ErrObservationOnly) {
		t.Fatalf("빌더가 일반 관측 응답을 생성함: %v", err)
	}
}

type fixtureBuildAction struct{ ref work.ResourceRef }

func (fixtureBuildAction) Kind() work.ActionKind        { return work.ActionRunBuild }
func (a fixtureBuildAction) Resource() work.ResourceRef { return a.ref }

func TestBuilderMapsAdmissionAndExecutionReceipts(t *testing.T) {
	resource := work.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	target := work.TargetRef{Kind: work.RuntimeDocker, AgentID: work.ID{4}, TargetID: work.ID{5}}
	key := work.WorkKey{InstallationID: work.ID{6}, OrganizationID: work.ID{7}, OperationID: work.ID{8}, TargetID: target.TargetID}
	envelope, err := runtime.BindVerifiedEnvelope(key, target, fixtureBuildAction{resource}, work.Digest{9})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		admit, fail error
		outcome     runtime.Outcome
		code        errcode.Code
	}{
		{"isolation held", buildkit.ErrIsolationHeld, nil, runtime.OutcomeRejected, errcode.RUN002},
		{"disk shortage", buildkit.ErrDiskUnavailable, nil, runtime.OutcomeRejected, errcode.RUN002},
		{"verification interrupted", nil, errors.Join(buildkit.ErrBuildInterrupted, buildkit.ErrIsolationHeld),
			runtime.OutcomeObserved, errcode.RUN002},
		{"buildkitd exited", nil, buildkit.ErrBuild, runtime.OutcomeObserved, errcode.BUILD001},
		{"busy", buildkit.ErrBuilderBusy, nil, runtime.OutcomeRejected, errcode.RUN002},
		{"input unsupported", nil, buildkit.ErrInput, runtime.OutcomeRejected, errcode.RUN001},
		{"cleanup failure", nil, errors.Join(buildkit.ErrCleanup, buildkit.ErrBuild), runtime.OutcomeObserved, errcode.RUN002},
		{"solve timeout", nil, errors.Join(buildkit.ErrBuildLimit, context.DeadlineExceeded), runtime.OutcomeObserved, errcode.BUILD002},
		{"output limit", nil, fmt.Errorf("%w (output)", buildkit.ErrBuildLimit), runtime.OutcomeObserved, errcode.BUILD002},
		{"memory limit", nil, fmt.Errorf("%w (memory)", buildkit.ErrBuildLimit), runtime.OutcomeObserved, errcode.BUILD002},
		{"limit before build failure", nil, errors.Join(buildkit.ErrBuildLimit, buildkit.ErrBuild), runtime.OutcomeObserved, errcode.BUILD002},
		{"cleanup before limit", nil, errors.Join(buildkit.ErrBuildLimit, buildkit.ErrCleanup), runtime.OutcomeObserved, errcode.RUN002},
		{"interruption before limit", nil, errors.Join(buildkit.ErrBuildLimit, buildkit.ErrBuildInterrupted), runtime.OutcomeObserved, errcode.RUN002},
		{"publish timeout", nil, context.DeadlineExceeded, runtime.OutcomeObserved, errcode.RUN002},
		{"checkout timeout", nil, context.DeadlineExceeded, runtime.OutcomeObserved, errcode.RUN002},
		{"bad export", nil, buildkit.ErrArchive, runtime.OutcomeObserved, errcode.BUILD001},
		{"unexpected", nil, errors.New("unexpected"), runtime.OutcomeObserved, errcode.PLATFORM001},
	} {
		t.Run(test.name, func(t *testing.T) {
			runner := builderWork{
				admit: func(context.Context) error { return test.admit },
				build: func(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error) {
					if test.admit != nil {
						t.Fatal("거부된 빌드에서 실행기 호출")
					}
					return runtime.Receipt{}, test.fail
				},
			}
			got, err := runner.Apply(t.Context(), envelope)
			if err != nil || got.Outcome != test.outcome || got.Code != string(test.code) || got.Resource != resource {
				t.Fatalf("영수증 불일치: %+v, %v", got, err)
			}
		})
	}
}

func TestBuildFailureLogsRedactedCause(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	key := work.WorkKey{OperationID: work.ID{8}, Step: 3}
	failure := errors.Join(buildkit.ErrBuild, errors.New("checkout source: token=synthetic-canary refused"))
	got := recordBuildFailure(t.Context(), key, work.ResourceRef{ID: work.ID{1}}, failure)
	line := logs.String()
	if got.Code != string(errcode.BUILD001) || strings.Contains(line, "synthetic-canary") ||
		!strings.Contains(line, "checkout source") || !strings.Contains(line, "code="+string(errcode.BUILD001)) ||
		!strings.Contains(line, "requirement=F-BLD-007") || !strings.Contains(line, key.OperationID.String()) {
		t.Fatalf("build failure log = %q, receipt %+v", line, got)
	}
}

func TestBuilderStopsWhenStartupRecoveryFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	host, err := buildkit.New(buildkit.Config{DockerPath: "/usr/bin/false", SocketPath: "/fixture.sock", ArtifactDir: dir, Managed: true,
		Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := (RuntimeComponents{builder: host}).runBuilder(t.Context(), "https://fixture.invalid", io.Discard); !errors.Is(err, buildkit.ErrIsolationHeld) {
		t.Fatalf("startup recovery did not hold the builder: %v", err)
	}
}

func TestBuilderSessionDisablesOrdinaryRuntimeReports(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	session := pinFixture(t, public, private, public)
	session.Organization, session.EnrollmentGeneration, session.TrustGeneration = work.ID{1}, 1, 1
	session.KeyID, session.Version = "fixture-agent", "0.1.0"
	dir := t.TempDir()
	secret := filepath.Join(dir, "sealing.key")
	raw := []byte("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG")
	defer clear(raw)
	if err := os.WriteFile(secret, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	config := RuntimeConfig{Role: work.RoleBuilder, Installation: work.ID{2}, DockerSocket: "/fixture.sock", JournalPath: filepath.Join(dir, "journal.db"),
		Target:  work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{3}, AgentID: work.ID{4}},
		Builder: &BuilderRuntimeConfig{SealingKeyFile: secret, SealingPublicKey: "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"}}
	components, err := session.bind(t.Context(), config, RuntimeComponents{Executor: builderWork{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := components.Close(); err != nil {
			t.Error(err)
		}
	})
	if components.session.reports.executor != nil || components.session.reports.journal != nil {
		t.Fatal("registered builder enabled workload observations")
	}
}

func TestBuilderRequiresSessionInItsOwnRegistration(t *testing.T) {
	const registration = `{"role":"builder","runtime":"docker","installationId":"00000000-0000-4000-8000-000000000001",
"targetId":"00000000-0000-4000-8000-000000000002","agentId":"00000000-0000-4000-8000-000000000003",
"dockerSocket":"/fixture.sock","journalPath":"/fixture.db","builder":{}`
	for _, name := range []string{"missing", sessionConfigEnv, edgeSessionConfigEnv} {
		t.Run(name, func(t *testing.T) {
			body := registration
			if name != "missing" {
				body += `,"session":{"organizationId":"00000000-0000-4000-8000-000000000004"}`
				t.Setenv(name, "{}")
			}
			t.Setenv(runtimeConfigEnv, body+"}")
			if _, err := openConfiguredRuntime(t.Context()); !errors.Is(err, errcode.AGENT001) {
				t.Fatalf("invalid builder registration accepted: %v", err)
			}
		})
	}
}
