package postgres

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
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

func TestDockerRuntimeProjectionRefusesUnsafeOrIncompletePins(t *testing.T) {
	secret, first, second := work.ID{1}, work.ID{2}, work.ID{3}
	approved := dockerSecretPin{secret: secret, version: first, allowed: true}
	env := map[string]any{"TOKEN": map[string]work.ID{"secretRef": secret}}
	spec := func(env map[string]any, mode string) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"env": env, "secretDelivery": map[string]string{"TOKEN": mode}})
		requireOK(t, err)
		return raw
	}
	for _, tc := range []struct {
		name  string
		raw   []byte
		pins  []dockerSecretPin
		byKey map[string]work.ID
	}{
		{"InvalidServiceObject", []byte(`[]`), []dockerSecretPin{approved}, nil},
		{"MalformedReference", spec(map[string]any{"TOKEN": true}, ""), []dockerSecretPin{approved}, nil},
		{"FileAliasAlreadyInEnv", spec(map[string]any{"TOKEN": env["TOKEN"], "TOKEN_FILE": "/custom/path"}, ""), []dockerSecretPin{approved}, nil},
		{"FileOnlySecretRequestedAsCompat", spec(env, "compat"), []dockerSecretPin{{secret: secret, version: first, allowed: true, fileOnly: true}}, nil},
		{"AmbiguousLegacyReference", spec(env, ""), []dockerSecretPin{approved, {secret: secret, version: second, allowed: true}}, nil},
		{"ApprovedVersionIsUnused", spec(env, ""), []dockerSecretPin{approved, {secret: secret, version: second, allowed: true}}, map[string]work.ID{"TOKEN": first}},
		{"KeyMissingFromSnapshot", spec(env, ""), []dockerSecretPin{approved}, map[string]work.ID{"MISSING": first}},
		{"InvalidEnvironmentKey", spec(map[string]any{"lowercase": env["TOKEN"]}, ""), []dockerSecretPin{approved}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := projectDockerSecretBindings(tc.raw, tc.pins, tc.byKey)
			if got != "" || !errors.Is(err, errcode.SECRET001) {
				t.Fatalf("불완전하거나 충돌하는 환경에서 전달 자료가 나왔습니다: %q, %v", got, err)
			}
		})
	}
	legacy, err := projectDockerSecretBindings(spec(map[string]any{"TOKEN": env["TOKEN"], "REGION": "local"}, "file"), []dockerSecretPin{approved}, nil)
	requireOK(t, err)
	refs, err := legacy.Refs()
	requireOK(t, err)
	if len(refs) != 1 || refs[0] != (work.RuntimeSecret{Key: "TOKEN", Version: first}) {
		t.Fatalf("키별 스냅샷 이전의 리비전에서 유일한 파일 전달 버전을 찾지 못했습니다: %v", refs)
	}
}

func TestDockerRuntimeProjectionBoundsDeliveryCount(t *testing.T) {
	secret, version := work.ID{1}, work.ID{2}
	env := make(map[string]any, work.MaxRuntimeSecrets+1)
	for i := range work.MaxRuntimeSecrets {
		env["KEY_"+strconv.Itoa(i)] = map[string]work.ID{"secretRef": secret}
	}
	pins := []dockerSecretPin{{secret: secret, version: version, allowed: true}}
	raw, err := json.Marshal(map[string]any{"env": env})
	requireOK(t, err)
	bindings, err := projectDockerSecretBindings(raw, pins, nil)
	requireOK(t, err)
	refs, err := bindings.Refs()
	requireOK(t, err)
	if len(refs) != work.MaxRuntimeSecrets {
		t.Fatalf("전달 상한에서 참조 %d개를 반환했습니다", len(refs))
	}
	env["OVER_LIMIT"] = map[string]work.ID{"secretRef": secret}
	raw, err = json.Marshal(map[string]any{"env": env})
	requireOK(t, err)
	bindings, err = projectDockerSecretBindings(raw, pins, nil)
	if bindings != "" || !errors.Is(err, errcode.SECRET001) {
		t.Fatalf("전달 상한을 넘은 입력이 처리됐습니다: %v", err)
	}
}

func TestRuntimeSnapshotRefusesUnapprovedEnvironmentReferences(t *testing.T) {
	service, secret, version := work.ID{1}, work.ID{2}, work.ID{3}
	raw, err := json.Marshal(map[string]any{"env": map[string]any{"TOKEN": map[string]work.ID{"secretRef": secret}}})
	requireOK(t, err)
	for _, tc := range []struct {
		name string
		row  sqlgen.ReadSupplyServicesRow
	}{
		{"InvalidSecretBindings", sqlgen.ReadSupplyServicesRow{ID: postgresID(service), Spec: raw, SecretBindings: []byte(`[]`)}},
		{"InvalidReference", sqlgen.ReadSupplyServicesRow{ID: postgresID(service), Spec: []byte(`{"env":{"TOKEN":42}}`), SecretBindings: []byte(`{}`)}},
		{"PinApprovedForAnotherService", sqlgen.ReadSupplyServicesRow{ID: postgresID(work.ID{4}), Spec: raw, SecretBindings: []byte(`{}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approved := []ports.SupplySecret{{Service: service, Generation: 1,
				Binding: ports.SecretVersionRef{SecretID: secret, VersionID: version, Purpose: work.RuntimeSecretPurpose}}}
			pins, err := snapshotServiceRuntimePins(tc.row, approved)
			if len(pins) != 0 || !errors.Is(err, errcode.SECRET001) {
				t.Fatalf("리비전 스냅샷이 승인되지 않은 버전을 고정했습니다: %v, %v", pins, err)
			}
		})
	}
}

func TestRuntimeSourceReviewRejectsRacingExplicitVersion(t *testing.T) {
	secret, version := work.ID{1}, work.ID{2}
	implicit := sourceSecretRef{id: secret, purpose: work.RuntimeSecretPurpose}
	explicit := sourceSecretRef{id: secret, version: version, purpose: work.RuntimeSecretPurpose}
	pins := map[sourceSecretRef]ports.SupplySecret{implicit: {Generation: 1}, explicit: {Generation: 2}}
	if consistentImplicitSecretPins(pins) {
		t.Fatal("명시 버전이 최신 조회보다 앞선 승인 스냅샷을 받아들였습니다")
	}
	pins[implicit] = ports.SupplySecret{Generation: 2}
	if !consistentImplicitSecretPins(pins) {
		t.Fatal("암묵 버전과 명시 버전이 같은 세대를 가리킬 수 있어야 합니다")
	}
}
