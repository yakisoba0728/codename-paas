package docker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func engineSecretFailure(method, path string, canary []byte) exchange {
	return exchange{method: method, path: path, status: http.StatusInternalServerError,
		body: encode(map[string]string{"message": "Docker diagnostic " + string(canary)})}
}

func TestSecretWrapperRefusesUnsafeImageAndVolume(t *testing.T) {
	for _, name := range []string{"ImageInspection", "NoImageConfig", "NoCommand", "VolumeCreate", "ForeignVolume", "SeedCreate"} {
		t.Run(name, func(t *testing.T) {
			in := secretPlacement()
			values, canaries := fixtureRuntimeValues(t, in)
			imagePath := "/images/image-id/json"
			volumeCreate := secretVolumeCreation(t, in)
			var script []exchange
			want, outcome := errcode.WORK002, runtime.OutcomeUnknown
			switch name {
			case "ImageInspection":
				script = []exchange{engineSecretFailure("GET", imagePath, canaries[0])}
			case "NoImageConfig":
				script = []exchange{get(imagePath, `{"Id":"image-id"}`)}
			case "NoCommand":
				script = []exchange{get(imagePath, `{"Id":"image-id","Config":{"Entrypoint":[""]}}`)}
				want, outcome = errcode.RUN002, runtime.OutcomeRejected
			case "VolumeCreate":
				script = []exchange{secretImageFixture(), engineSecretFailure("POST", "/volumes/create", canaries[0])}
			case "ForeignVolume":
				foreign := secretVolumeFixture(in)
				delete(foreign.Labels, ownerLabel)
				volumeCreate.body = encode(foreign)
				script = []exchange{secretImageFixture(), volumeCreate}
				want, outcome = errcode.RES002, runtime.OutcomeRejected
			case "SeedCreate":
				script = []exchange{secretImageFixture(), volumeCreate, mutate("POST", "/containers/create", `{"Id":""}`)}
			default:
				t.Fatalf("정의되지 않은 래퍼 실패 사례: %s", name)
			}
			e := fakeExecutor(t, append(secretApplyPrelude(in), script...)...)
			assertSecretFailure(t, t.Context(), e, in, values, canaries, outcome, want)
		})
	}
}

func TestSecretWrapperRemovesOnlyOwnedVolumeAfterCopyFailure(t *testing.T) {
	for _, owned := range []bool{true, false} {
		name := "Owned"
		if !owned {
			name = "OwnershipLost"
		}
		t.Run(name, func(t *testing.T) {
			in := secretPlacement()
			values, canaries := fixtureRuntimeValues(t, in)
			path := "/volumes/" + secretWrapperName(in)
			volume := secretVolumeFixture(in)
			if !owned {
				delete(volume.Labels, revisionLabel)
			}
			script := append(secretApplyPrelude(in), secretImageFixture(), secretVolumeCreation(t, in), secretSeedCreation(t, in),
				engineSecretFailure("PUT", "/containers/seed/archive", canaries[0]), mutate("DELETE", "/containers/seed", ""), get(path, encode(volume)))
			if owned {
				script = append(script, mutate("DELETE", path, ""))
			}
			e := fakeExecutor(t, script...)
			assertSecretFailure(t, t.Context(), e, in, values, canaries, runtime.OutcomeUnknown, errcode.WORK002)
		})
	}
}

func TestSecretWrapperSeedCleanupFailurePreventsWorkloadCreation(t *testing.T) {
	in := secretPlacement()
	values, canaries := fixtureRuntimeValues(t, in)
	script := append(secretApplyPrelude(in), secretImageFixture(), secretVolumeCreation(t, in), secretSeedCreation(t, in),
		secretWrapperArchive(t), engineSecretFailure("DELETE", "/containers/seed", canaries[0]))
	e := fakeExecutor(t, script...)
	assertSecretFailure(t, t.Context(), e, in, values, canaries, runtime.OutcomeUnknown, errcode.WORK002)
}

func secretApplyPrelude(in runtime.ResolvedPlacement) []exchange {
	return []exchange{engineVersion(), get("/containers/json", "[]"), get("/containers/json", "[]"),
		networkList(in), inspectNetworkFixture(in, true), inspectedImage(imageReference(in))}
}

func assertSecretFailure(t *testing.T, ctx context.Context, e *Executor, in runtime.ResolvedPlacement,
	values []runtime.DockerSecretValue, canaries [][]byte, outcome runtime.Outcome, want errcode.Code) {
	t.Helper()
	receipt, err := e.ApplyWithRuntimeSecrets(ctx, envelope(t, in), secretvalue.Value{}, values)
	if !errors.Is(err, want) || receipt.Outcome != outcome || receipt.Resource != in.Resource || receipt.Code != string(want) {
		t.Fatalf("Docker 시크릿 실패 결과 = %+v, %v", receipt, err)
	}
	assertNoSecretCanary(t, []byte(encode(receipt)+err.Error()), canaries)
}

func TestSecretAttachFailurePreventsStartingWorkload(t *testing.T) {
	in := secretPlacement()
	values, canaries := fixtureRuntimeValues(t, in)
	created := inspectFixture(in, "current", "created", containerLabels(in))
	e := fakeExecutorAt(t, filepath.Join(t.TempDir(), "missing.sock"),
		engineVersion(), containerList(in, "current"), created, containerList(in, "current"), created,
		networkList(in), inspectNetworkFixture(in, true), inspectedImage(imageReference(in)))
	assertSecretFailure(t, t.Context(), e, in, values, canaries, runtime.OutcomeUnknown, errcode.WORK002)
}

func TestSecretStreamStopsAfterFailedStartOrUnavailableValue(t *testing.T) {
	for _, test := range []struct {
		name string
		fail bool
	}{{"StartFailed", true}, {"ValueDestroyed", false}} {
		t.Run(test.name, func(t *testing.T) {
			in := secretPlacement()
			values, canaries := fixtureRuntimeValues(t, in)
			started := make(chan struct{})
			socket, _, attach := serveRuntimeSecretAttach(t, started)
			start := mutate("POST", "/containers/current/start", "")
			if test.fail {
				start = engineSecretFailure("POST", "/containers/current/start", canaries[0])
			} else {
				values[0].Value.Destroy()
			}
			start.check = func(_ *http.Request) { close(started) }
			created := inspectFixture(in, "current", "created", containerLabels(in))
			e := fakeExecutorAt(t, socket, engineVersion(), containerList(in, "current"), created, containerList(in, "current"), created,
				networkList(in), inspectNetworkFixture(in, true), inspectedImage(imageReference(in)), start)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			assertSecretFailure(t, ctx, e, in, values, canaries, runtime.OutcomeUnknown, errcode.WORK002)
			select {
			case info := <-attach:
				if info.err != nil || !info.stdinOnly || !info.started || len(info.body) != 0 {
					t.Fatalf("Docker 시작 실패 또는 값 파기 뒤 평문 스트림이 열려 있습니다: %v", info.err)
				}
			case <-ctx.Done():
				t.Fatal("실패한 배포의 Docker stdin이 닫히지 않았습니다")
			}
		})
	}
}

type failedSecretHeader struct{ writes int }

func (w *failedSecretHeader) Write([]byte) (int, error) {
	w.writes++
	return 0, io.ErrClosedPipe
}

func TestWriteSecretFrameStopsWhenHeaderFails(t *testing.T) {
	writer := &failedSecretHeader{}
	if err := writeSecretFrame(writer, []byte{1, 2}); !errors.Is(err, io.ErrClosedPipe) || writer.writes != 1 {
		t.Fatalf("길이 헤더 기록 실패 후 페이로드 기록을 시도했습니다: 기록 %d회, %v", writer.writes, err)
	}
}

func TestSecretRestartFailureKeepsAppliedInstanceAndCleansCandidateWrapper(t *testing.T) {
	for _, test := range []struct {
		name    string
		inspect int
		remove  int
		want    errcode.Code
		outcome runtime.Outcome
	}{
		{"WrapperRemoved", http.StatusOK, http.StatusNoContent, errcode.RUN002, runtime.OutcomeRejected},
		{"WrapperConcurrentlyRemoved", http.StatusOK, http.StatusNotFound, errcode.RUN002, runtime.OutcomeRejected},
		{"WrapperInspectionFailed", http.StatusInternalServerError, 0, errcode.WORK002, runtime.OutcomeUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			prior := secretPlacement()
			in := prior
			in.RestartOrdinal, in.Resource.Fence = 1, 2
			values, canaries := fixtureRuntimeValues(t, in)
			created := inspectFixture(in, "current", "created", containerLabels(in))
			path := "/volumes/" + secretWrapperName(in)
			script := []exchange{engineVersion(), containerList(prior, "prior"), inspectFixture(prior, "prior", "running", containerLabels(prior)),
				containerList(in, "current"), created, networkList(in), inspectNetworkFixture(in, true), inspectedImage(imageReference(in)),
				mutate("POST", "/containers/current/stop", ""), inspectFixture(in, "current", "exited", containerLabels(in)),
				mutate("DELETE", "/containers/current", "")}
			if test.inspect == http.StatusOK {
				script = append(script, get(path, encode(secretVolumeFixture(in))), exchange{method: "DELETE", path: path, status: test.remove})
			} else {
				script = append(script, engineSecretFailure("GET", path, canaries[0]))
			}
			e := fakeExecutorAt(t, filepath.Join(t.TempDir(), "absent.sock"), script...)
			root, lock, err := e.lock(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			priorEnvelope := envelope(t, prior)
			err = errors.Join(e.recordFence(root, prior), e.recordApplied(root, prior, priorEnvelope), root.Close(), lock.Close())
			if err != nil {
				t.Fatal(err)
			}
			assertSecretFailure(t, t.Context(), e, in, values, canaries, test.outcome, test.want)
			assertAppliedSecretInstance(t, e, prior, priorEnvelope.Digest())
		})
	}
}

func assertAppliedSecretInstance(t *testing.T, e *Executor, prior runtime.ResolvedPlacement, digest work.Digest) {
	t.Helper()
	root, lock, err := e.lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	applied, err := e.applied(t.Context(), root, prior.Resource.ID)
	if err := errors.Join(err, root.Close(), lock.Close()); err != nil {
		t.Fatal(err)
	}
	if applied.RestartOrdinal != prior.RestartOrdinal || applied.RevisionID != prior.RevisionID || applied.WorkDigest != digest {
		t.Fatalf("시크릿 전달 실패 뒤 적용 기록이 후보로 바뀌었습니다: %+v", applied)
	}
}
