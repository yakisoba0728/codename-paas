package bootstrap

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestBuildMaterialHeldForSingleScopeAndConsumedOnce(t *testing.T) {
	vault := newMaterialTestVault(t)
	scope := buildMaterialScope{operation: work.ID{1}, artifact: work.ID{2}, scope: workcodec.BuildScope{Project: work.ID{3}}}
	other := scope
	other.scope.Project = work.ID{4}
	action := workcodec.BuildDelivery{Key: "registry-push", Purpose: "registry-push", Version: work.ID{5}}
	if err := vault.hold(scope, action, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if len(vault.take(other)) != 0 {
		t.Fatal("다른 프로젝트에서 빌드 자격을 수령함")
	}
	set := vault.take(scope)
	defer clearBuildMaterial(set)
	if len(set) != 1 || len(vault.take(scope)) != 0 {
		t.Fatal("빌드 자격이 한 번만 소비되지 않음")
	}
	entry := set["registry-push"]
	if !matchBuildMaterial(entry, "registry-push", action.Version.String(), entry.expires.Add(-time.Nanosecond)) ||
		matchBuildMaterial(entry, "registry-push", action.Version.String(), entry.expires) ||
		matchBuildMaterial(entry, "registry-push", work.ID{9}.String(), time.Now()) {
		t.Fatal("빌드 자격 기한 또는 버전 대조가 어긋남")
	}
}

func TestBuildMaterialReplacementAndExpiryDestroyPlaintext(t *testing.T) {
	vault := newMaterialTestVault(t)
	scope := buildMaterialScope{operation: work.ID{1}}
	action := workcodec.BuildDelivery{Key: "source-token", Purpose: "source-key", Version: work.ID{5}}
	if err := vault.hold(scope, action, []byte("ghs_first")); err != nil {
		t.Fatal(err)
	}
	first := vault.sets[scope][action.Key]
	if remaining := time.Until(first.expires); remaining <= 119*time.Second || remaining > 120*time.Second {
		t.Fatalf("자격 보유 기한: %s", remaining)
	}
	if err := vault.hold(scope, action, []byte("ghs_later")); err != nil {
		t.Fatal(err)
	}
	second := vault.sets[scope][action.Key]
	vault.expire(scope, action.Key, first)
	if vault.sets[scope][action.Key] != second {
		t.Fatal("이전 보유 시간의 만료가 교체한 값을 삭제함")
	}
	vault.expire(scope, action.Key, second)
	for _, entry := range []*heldBuildMaterial{first, second} {
		if err := entry.value.Reveal(func([]byte) error { return nil }); err == nil {
			t.Fatal("교체되거나 만료된 평문이 남음")
		}
	}
	if len(vault.take(scope)) != 0 {
		t.Fatal("만료된 자격의 참조가 남음")
	}
	for _, raw := range []string{"", "header.payload.signature", "-----BEGIN PRIVATE KEY-----\n", "ghs_fixture\n"} {
		if validInstallationToken([]byte(raw)) {
			t.Fatal("소스 토큰이 아닌 값을 허용함")
		}
	}
}

func newMaterialTestVault(t *testing.T) *buildMaterialVault {
	t.Helper()
	vault := &buildMaterialVault{node: &secretfiles.Node{}, sets: make(map[buildMaterialScope]map[string]*heldBuildMaterial)}
	t.Cleanup(func() { _ = vault.Close() })
	return vault
}
