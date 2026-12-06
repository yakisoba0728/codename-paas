package postgres

import (
	"encoding/json"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestSnapshotPinsImplicitRuntimeSecretToApprovedLatest(t *testing.T) {
	service, secret, old, current := work.ID{1}, work.ID{2}, work.ID{3}, work.ID{4}
	raw, err := json.Marshal(map[string]any{"env": map[string]any{
		"OLD_KEY": map[string]work.ID{"secretRef": secret}, "CURRENT_KEY": map[string]work.ID{"secretRef": secret},
	}})
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := json.Marshal(map[string]work.ID{"OLD_KEY": old})
	if err != nil {
		t.Fatal(err)
	}
	approved := []ports.SupplySecret{
		{Service: service, Generation: 1, Binding: ports.SecretVersionRef{SecretID: secret, VersionID: old, Purpose: "runtime"}},
		{Service: service, Generation: 2, Binding: ports.SecretVersionRef{SecretID: secret, VersionID: current, Purpose: "runtime"}},
	}
	byKey, err := snapshotServiceRuntimePins(sqlgen.ReadSupplyServicesRow{
		ID: postgresID(service), Spec: raw, SecretBindings: explicit,
	}, approved)
	if err != nil || byKey["OLD_KEY"] != old || byKey["CURRENT_KEY"] != current {
		t.Fatalf("승인된 키별 버전을 보존하지 못했습니다: %v %v", byKey, err)
	}
	_, err = projectDockerSecretBindings(raw, []dockerSecretPin{
		{secret: secret, version: old, allowed: true}, {secret: secret, version: current, allowed: true},
	}, byKey)
	if err != nil {
		t.Fatalf("명시 버전과 최신 버전을 함께 실행 입력에 넣을 수 없습니다: %v", err)
	}
}

func TestProjectDockerSecretBindingsUsesPinnedVersionsByKey(t *testing.T) {
	secret, first, second := work.ID{1}, work.ID{2}, work.ID{3}
	raw, err := json.Marshal(map[string]any{
		"env":            map[string]any{"FIRST": map[string]work.ID{"secretRef": secret}, "SECOND": map[string]work.ID{"secretRef": secret}},
		"secretDelivery": map[string]string{"SECOND": "file"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pins := []dockerSecretPin{{secret: secret, version: second, allowed: true}, {secret: secret, version: first, allowed: true}}
	byKey := map[string]work.ID{"FIRST": first, "SECOND": second}
	encoded, err := projectDockerSecretBindings(raw, pins, byKey)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := encoded.Refs()
	if err != nil || len(refs) != 2 || refs[0] != (work.RuntimeSecret{Key: "FIRST", Version: first, Compat: true}) ||
		refs[1] != (work.RuntimeSecret{Key: "SECOND", Version: second}) {
		t.Fatal("리비전에 고정한 키별 버전 또는 전달 모드가 달라졌습니다")
	}
	pins[1].allowed = false
	if _, err := projectDockerSecretBindings(raw, pins, byKey); err == nil {
		t.Fatal("폐기 버전이 배포에 포함됐습니다")
	}
}

func TestDockerSecretDeliveryStepDoesNotSelectRolloutReceipt(t *testing.T) {
	for _, logical := range []work.StepNumber{0, 4, 10} {
		_, private := work.DockerPullSteps(logical, true)
		for _, ensure := range []work.StepNumber{logical, private} {
			step, ok := work.DockerSecretStep(ensure, 0)
			if !ok {
				t.Fatal("시크릿 전달 단계 번호를 배정하지 못했습니다")
			}
			selection, err := (&tenantTx{}).lockRolloutReceipt(t.Context(), ports.StepKey{Step: step})
			if err != nil || selection != nil {
				t.Fatal("시크릿 전달 영수증이 배포 단계를 선택했습니다")
			}
		}
	}
}
