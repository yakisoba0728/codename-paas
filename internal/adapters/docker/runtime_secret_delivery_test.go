package docker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/volume"
)

func secretPlacement() runtime.ResolvedPlacement {
	in := testPlacement()
	in.Docker.SecretScope = runtime.DockerSecretScope{Project: work.ID{11}, Trust: 1, Enrollment: 1}
	in.Docker.Secrets = []work.RuntimeSecret{
		{Key: "COMPAT_TOKEN", Version: work.ID{12}, Compat: true},
		{Key: "FILE_TOKEN", Version: work.ID{13}},
	}
	return in
}

func fixtureRuntimeValues(t *testing.T, in runtime.ResolvedPlacement) ([]runtime.DockerSecretValue, [][]byte) {
	t.Helper()
	values := make([]runtime.DockerSecretValue, len(in.Docker.Secrets))
	canaries := make([][]byte, len(values))
	for i, ref := range in.Docker.Secrets {
		canaries[i] = []byte(rand.Text())
		values[i] = runtime.DockerSecretValue{Ref: ref, Value: secretvalue.New(canaries[i])}
		t.Cleanup(values[i].Value.Destroy)
		t.Cleanup(func() { clear(canaries[i]) })
	}
	return values, canaries
}

func TestRuntimeSecretsRejectUnboundValuesBeforeEngineCalls(t *testing.T) {
	in := secretPlacement()
	for _, tc := range []struct {
		name   string
		mutate func([]runtime.DockerSecretValue) []runtime.DockerSecretValue
	}{
		{"Missing", func(v []runtime.DockerSecretValue) []runtime.DockerSecretValue { return v[:1] }},
		{"Reordered", func(v []runtime.DockerSecretValue) []runtime.DockerSecretValue {
			v[0], v[1] = v[1], v[0]
			return v
		}},
		{"OtherVersion", func(v []runtime.DockerSecretValue) []runtime.DockerSecretValue {
			v[1].Ref.Version = work.ID{99}
			return v
		}},
		{"OtherMode", func(v []runtime.DockerSecretValue) []runtime.DockerSecretValue {
			v[1].Ref.Compat = !v[1].Ref.Compat
			return v
		}},
		{"Unavailable", func(v []runtime.DockerSecretValue) []runtime.DockerSecretValue {
			v[1].Value = secretvalue.Value{}
			return v
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values, canaries := fixtureRuntimeValues(t, in)
			e := fakeExecutor(t)
			receipt, err := e.ApplyWithRuntimeSecrets(t.Context(), envelope(t, in), secretvalue.Value{}, tc.mutate(slices.Clone(values)))
			if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected || receipt.Resource != in.Resource {
				t.Fatalf("서명된 참조에 결속되지 않은 값의 처리 결과 = %+v, %v", receipt, err)
			}
			assertNoSecretCanary(t, []byte(encode(receipt)+err.Error()), canaries)
		})
	}
}

func TestRuntimeSecretsReuseOnlyContainerWithSameBindings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mutate   func(map[string]string, runtime.ResolvedPlacement)
		outcome  runtime.Outcome
		expected error
	}{
		{"Replay", nil, runtime.OutcomeObserved, nil},
		{"ChangedVersion", func(_ map[string]string, in runtime.ResolvedPlacement) {
			in.Docker.Secrets[1].Version = work.ID{99}
		}, runtime.OutcomeRejected, errcode.RES002},
		{"MissingWrapper", func(labels map[string]string, _ runtime.ResolvedPlacement) {
			delete(labels, secretWrapperLabel)
		}, runtime.OutcomeRejected, errcode.RES002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := secretPlacement()
			labels := containerLabels(in)
			if tc.mutate != nil {
				tc.mutate(labels, in)
			}
			values, _ := fixtureRuntimeValues(t, in)
			running := inspectFixture(in, "current", "running", labels)
			steps := []exchange{engineVersion(), containerList(in, "current"), running,
				containerList(in, "current"), running, networkList(in), inspectNetworkFixture(in, true), inspectedImage(imageReference(in))}
			if tc.expected == nil {
				steps = append(steps, running)
			}
			e := fakeExecutor(t, steps...)
			receipt, err := e.ApplyWithRuntimeSecrets(t.Context(), envelope(t, in), secretvalue.Value{}, values)
			if !errors.Is(err, tc.expected) || receipt.Outcome != tc.outcome {
				t.Fatalf("기존 컨테이너의 결속 재검증 결과 = %+v, %v", receipt, err)
			}
		})
	}
}

func TestRuntimeSecretsUseScopedWrapperAndPrivateStdin(t *testing.T) {
	in := secretPlacement()
	values, canaries := fixtureRuntimeValues(t, in)
	started := make(chan struct{})
	socket, opening, attached := serveRuntimeSecretAttach(t, started)

	start := mutate("POST", "/containers/current/start", "")
	start.check = func(_ *http.Request) {
		select {
		case <-opening:
		default:
			t.Fatal("Docker가 stdin attach를 받기 전에 컨테이너가 시작됐습니다")
		}
		close(started)
	}
	steps := append(secretApplyPrelude(in), secretImageFixture(), secretVolumeCreation(t, in), secretSeedCreation(t, in), secretWrapperArchive(t),
		mutate("DELETE", "/containers/seed", ""), secretWorkloadCreation(t, in, canaries),
		inspectFixture(in, "current", "created", containerLabels(in)), start,
		inspectFixture(in, "current", "running", containerLabels(in)))
	e := fakeExecutorAt(t, socket, steps...)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	got, err := e.ApplyWithRuntimeSecrets(ctx, envelope(t, in), secretvalue.Value{}, values)
	if err != nil || got.Outcome != runtime.OutcomeObserved || got.Resource != in.Resource || got.Code != "" {
		t.Fatalf("시크릿을 바인딩한 배포 결과 = %+v, %v", got, err)
	}
	assertNoSecretCanary(t, []byte(encode(got)), canaries)
	select {
	case stream := <-attached:
		if stream.err != nil || !stream.stdinOnly || !stream.started {
			t.Fatalf("Docker stdin 전용 attach 또는 시작 순서가 다릅니다: %v", stream.err)
		}
		checkRuntimeSecretFrames(t, stream.body, canaries)
	case <-ctx.Done():
		t.Fatal("Docker attach 입력이 종료되지 않았습니다")
	}
}

func secretImageFixture() exchange {
	return get("/images/image-id/json", `{"Id":"image-id","Config":{"Entrypoint":["/usr/bin/app","serve"],"Cmd":["--port=8080"],"Env":["COMPAT_TOKEN=image-value","COMPAT_TOKEN_FILE=image-path","FILE_TOKEN=image-value"]}}`)
}

func secretVolumeFixture(in runtime.ResolvedPlacement) volume.Volume {
	return volume.Volume{Name: secretWrapperName(in), Driver: "local", Scope: "local", Labels: secretWrapperLabels(in)}
}

func secretVolumeCreation(t *testing.T, in runtime.ResolvedPlacement) exchange {
	t.Helper()
	create := mutate("POST", "/volumes/create", encode(secretVolumeFixture(in)))
	create.check = func(r *http.Request) {
		var spec struct {
			Name, Driver string
			Labels       map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			t.Fatal(err)
		}
		if spec.Name != containerName(in)+"-entrypoint" || spec.Driver != "local" ||
			!labelsMatch(spec.Labels, resourceLabels(in)) || spec.Labels[revisionLabel] != in.RevisionID.String() || spec.Labels[secretWrapperLabel] != "true" {
			t.Fatal("래퍼 볼륨을 해당 배포의 소유 라벨로 만들지 않았습니다")
		}
	}
	return create
}

func secretSeedCreation(t *testing.T, in runtime.ResolvedPlacement) exchange {
	t.Helper()
	create := mutate("POST", "/containers/create", `{"Id":"seed"}`)
	create.check = func(r *http.Request) {
		var spec struct {
			container.Config
			HostConfig container.HostConfig
		}
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			t.Fatal(err)
		}
		if r.URL.Query().Get("name") != secretWrapperName(in)+"-seed" || spec.Image != "image-id" ||
			!slices.Equal(spec.Entrypoint, []string{"/dev/null"}) || spec.HostConfig.NetworkMode != "none" ||
			!spec.HostConfig.ReadonlyRootfs || !slices.Equal(spec.HostConfig.CapDrop, []string{"ALL"}) ||
			!labelsMatch(spec.Labels, secretWrapperLabels(in)) || len(spec.HostConfig.Mounts) != 1 {
			t.Fatal("래퍼 복사용 컨테이너가 배포에 결속되거나 격리되지 않았습니다")
		}
		m := spec.HostConfig.Mounts[0]
		if m.Type != mount.TypeVolume || m.Source != secretWrapperName(in) || m.Target != wrapperSeedDir || m.VolumeOptions == nil || !m.VolumeOptions.NoCopy {
			t.Fatal("복사용 컨테이너에 해당 래퍼 볼륨을 연결하지 않았습니다")
		}
	}
	return create
}

func secretWrapperArchive(t *testing.T) exchange {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Dir(executable))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(executable))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	want := sha256.New()
	size, err := io.Copy(want, file)
	if err != nil {
		t.Fatal(err)
	}
	copyBinary := mutate("PUT", "/containers/seed/archive", "")
	copyBinary.check = func(r *http.Request) {
		if r.URL.Query().Get("path") != wrapperSeedDir {
			t.Fatalf("래퍼 실행 파일 복사 경로가 다릅니다: %q", r.URL.Query().Get("path"))
		}
		archive := tar.NewReader(r.Body)
		header, err := archive.Next()
		if err != nil || header.Name != filepath.Base(runtime.WorkloadEntrypoint) || header.Mode != 0o555 || header.Size != size {
			t.Fatalf("래퍼 tar 항목의 이름, 모드 또는 길이가 다릅니다: %+v, %v", header, err)
		}
		got := sha256.New()
		if _, err := io.Copy(got, archive); err != nil || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Fatal("래퍼 tar에 실행 중인 바이너리가 그대로 담기지 않았습니다")
		}
		if _, err := archive.Next(); !errors.Is(err, io.EOF) {
			t.Fatal("래퍼 tar에 실행 파일 이외의 항목이 있습니다")
		}
	}
	return copyBinary
}

func secretWorkloadCreation(t *testing.T, in runtime.ResolvedPlacement, canaries [][]byte) exchange {
	t.Helper()
	create := mutate("POST", "/containers/create", `{"Id":"current"}`)
	create.check = func(r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecretCanary(t, raw, canaries)
		var spec struct {
			container.Config
			HostConfig container.HostConfig
		}
		if err := json.Unmarshal(raw, &spec); err != nil {
			t.Fatal(err)
		}
		wantEntry := []string{runtime.WorkloadEntrypoint, "docker-entrypoint", "+COMPAT_TOKEN", "-FILE_TOKEN", "--"}
		wantCommand := []string{"/usr/bin/app", "serve", "--port=8080"}
		wantEnv := []string{"COMPAT_TOKEN", "COMPAT_TOKEN_FILE", "FILE_TOKEN", "FILE_TOKEN_FILE=" + runtime.WorkloadSecretDir + "/FILE_TOKEN"}
		if !slices.Equal(spec.Entrypoint, wantEntry) || !slices.Equal(spec.Cmd, wantCommand) || !slices.Equal(spec.Env, wantEnv) {
			t.Fatal("원래 명령 보존 또는 file·compat 환경 설정이 다릅니다")
		}
		if spec.Labels[secretWrapperLabel] != "true" || spec.Labels[secretBindingLabel] != secretBindingDigest(in.Docker.Secrets) ||
			spec.User != "10000:10000" || !spec.OpenStdin || !spec.StdinOnce || !spec.HostConfig.ReadonlyRootfs ||
			spec.HostConfig.Init == nil || !*spec.HostConfig.Init || len(spec.HostConfig.Mounts) != 1 {
			t.Fatal("배포 설정에 시크릿 결속, stdin 또는 격리 설정이 빠졌습니다")
		}
		const tmpfs = "nosuid,nodev,noexec,mode=0700,size=64m,uid=10000,gid=10000"
		m := spec.HostConfig.Mounts[0]
		if spec.HostConfig.Tmpfs[runtime.WorkloadSecretDir] != tmpfs || !m.ReadOnly || m.Type != mount.TypeVolume ||
			m.Source != secretWrapperName(in) || m.Target != runtime.WorkloadEntrypoint || m.VolumeOptions == nil ||
			!m.VolumeOptions.NoCopy || m.VolumeOptions.Subpath != filepath.Base(runtime.WorkloadEntrypoint) {
			t.Fatal("시크릿 tmpfs 또는 읽기 전용 래퍼 마운트의 접근 권한이 다릅니다")
		}
	}
	return create
}

func assertNoSecretCanary(t *testing.T, raw []byte, canaries [][]byte) {
	t.Helper()
	for _, canary := range canaries {
		if bytes.Contains(raw, canary) {
			t.Fatal("시크릿 평문이 Docker 생성 요청 또는 영수증에 들어갔습니다")
		}
	}
}

type runtimeSecretAttach struct {
	stdinOnly, started bool
	body               []byte
	err                error
}

func serveRuntimeSecretAttach(t *testing.T, started <-chan struct{}) (string, <-chan struct{}, <-chan runtimeSecretAttach) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan runtimeSecretAttach, 1)
	opening := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			result <- runtimeSecretAttach{err: err}
			return
		}
		defer func() { _ = conn.Close() }()
		result <- readRuntimeSecretAttach(conn, opening, started)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return socket, opening, result
}

func readRuntimeSecretAttach(conn net.Conn, opening chan<- struct{}, started <-chan struct{}) runtimeSecretAttach {
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return runtimeSecretAttach{err: err}
	}
	reader := bufio.NewReader(conn)
	r, err := http.ReadRequest(reader)
	if err != nil {
		return runtimeSecretAttach{err: err}
	}
	defer func() { _ = r.Body.Close() }()
	q := r.URL.Query()
	verified := r.Method == http.MethodPost && r.URL.Path == "/v1.57/containers/current/attach" &&
		r.Header.Get("Upgrade") == "tcp" && len(q) == 2 && q.Get("stdin") == "1" && q.Get("stream") == "1"
	close(opening)
	const upgrade = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
	if _, err = io.WriteString(conn, upgrade); err != nil {
		return runtimeSecretAttach{err: err}
	}
	body, err := io.ReadAll(io.LimitReader(reader, 2*(4+work.MaxRuntimeSecretSize)+1))
	seenStart := false
	select {
	case <-started:
		seenStart = true
	default:
	}
	return runtimeSecretAttach{stdinOnly: verified, started: seenStart, body: body, err: err}
}

func checkRuntimeSecretFrames(t *testing.T, body []byte, expected [][]byte) {
	t.Helper()
	reader := bytes.NewReader(body)
	for i, want := range expected {
		var size uint32
		if err := binary.Read(reader, binary.BigEndian, &size); err != nil || int(size) != len(want) {
			t.Fatalf("시크릿 프레임 %d의 길이가 다릅니다", i)
		}
		got := make([]byte, size)
		if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("시크릿 프레임 %d의 순서 또는 페이로드가 다릅니다", i)
		}
	}
	if reader.Len() != 0 {
		t.Fatal("두 시크릿 프레임 뒤에 추가 데이터가 있습니다")
	}
}
