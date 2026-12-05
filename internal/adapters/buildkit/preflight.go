package buildkit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
)

const usernsRestriction = "kernel.apparmor_restrict_unprivileged_userns"

// rootlessArgs are shared by the build container and the startup check, so the
// check exercises the same user namespace path as buildkitd.
var rootlessArgs = []string{"--user=1000:1000", "--init",
	"--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined", "--security-opt=systempaths=unconfined"}

func inspectImage(socket string) func(context.Context, string) error {
	return func(ctx context.Context, image string) error {
		docker, err := builderDockerClient(socket)
		if err != nil {
			return err
		}
		defer func() { _ = docker.Close() }()
		_, err = docker.ImageInspect(ctx, image)
		return err
	}
}

// preflight checks what builds need from the dedicated engine and the kernel.
// It reads host settings only; changing them is the operator's decision.
func (b *Builder) preflight(ctx context.Context, readSetting func(string) ([]byte, error)) error {
	var missing error
	for _, image := range []string{Image, NetworkImage} {
		if b.imageExists(ctx, image) != nil {
			missing = errors.Join(missing, fmt.Errorf("빌더 사전 점검 실패: 전용 Docker 엔진(%s)에서 고정 이미지 %s를 찾지 못했습니다. "+
				"빌더는 이미지를 받지 않습니다. 관리자가 docker --host=unix://%s pull %s 로 적재한 뒤 빌더 서비스를 다시 시작하세요",
				b.socketPath, image, b.socketPath, image))
		}
	}
	if missing != nil {
		return missing
	}
	stage, err := b.checkStage()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	session := buildSession{builder: b, stage: stage, name: b.prefix + strings.ToLower(rand.Text())}
	args := append([]string{"run", "--rm", "--pull=never", "--network=none", "--label", "codename.build=" + session.name}, rootlessArgs...)
	_, err = session.docker(ctx, nil, append(args, "--entrypoint=rootlesskit", Image, "true")...)
	if err == nil {
		return nil
	}
	output := FailureDiagnostic(err)
	if value, readErr := readSetting("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); readErr == nil && strings.TrimSpace(string(value)) == "1" {
		return fmt.Errorf("빌더 사전 점검 실패: BuildKit 컨테이너가 rootless 사용자 네임스페이스를 만들지 못했습니다(%s=1). "+
			"관리자가 /usr/bin/rootlesskit에 userns를 허용하는 AppArmor 프로필(Ubuntu apparmor 패키지의 rootlesskit)을 적재하거나, "+
			"전용 빌더 호스트에 한해 sudo sysctl -w %s=0 을 적용하고 /etc/sysctl.d/에 유지한 뒤 빌더 서비스를 다시 시작하세요. 출력: %s",
			usernsRestriction, usernsRestriction, output)
	}
	return fmt.Errorf("빌더 사전 점검 실패: BuildKit 컨테이너에서 rootlesskit을 실행하지 못했습니다. "+
		"전용 Docker 엔진 상태와 커널의 비특권 사용자 네임스페이스 설정을 확인한 뒤 빌더 서비스를 다시 시작하세요. 출력: %s", output)
}
