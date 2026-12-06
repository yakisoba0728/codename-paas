package workcodec

import (
	"bytes"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestDockerSecretReferencesAreInSignedInput(t *testing.T) {
	input := DockerRevisionInput{Application: work.ID{1}, Service: work.ID{2}, Revision: work.ID{3},
		Placement: work.ID{4}, ImageDigest: work.Digest{5}, Slot: 1, Port: 8080, Repository: "registry.example.com/team/web"}
	_, plain, err := PrepareDockerRevision(input)
	if err != nil {
		t.Fatal(err)
	}
	before, err := Canonical(&agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{
		ApplicationId: input.Application.String(), ServiceId: input.Service.String(), RevisionId: input.Revision.String(),
		PlacementId: input.Placement.String(), Slot: 1,
		Image: &agentv1.ImageReference{Repository: input.Repository, Digest: input.ImageDigest[:]},
		Ports: []*agentv1.ServicePort{{Name: "http", Port: 8080, Protocol: "tcp"}},
	}}})
	if err != nil || !bytes.Equal(plain, before) {
		t.Fatal("시크릿 없는 입력의 정규 바이트가 달라졌습니다")
	}
	input.Secrets = []work.RuntimeSecret{{Key: "API_KEY", Version: work.ID{6}}, {Key: "DB_PASSWORD", Version: work.ID{7}, Compat: true}}
	initial, canonical, err := PrepareDockerRevision(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Secrets[0], input.Secrets[1] = input.Secrets[1], input.Secrets[0]
	_, reversed, err := PrepareDockerRevision(input)
	if err != nil || !bytes.Equal(canonical, reversed) {
		t.Fatal("시크릿 입력을 키 순으로 정규화하지 않았습니다")
	}
	input.Secrets[0].Version = work.ID{8}
	changed, _, err := PrepareDockerRevision(input)
	if err != nil || changed.Digest == initial.Digest {
		t.Fatal("다른 시크릿 버전의 서명 digest가 일치합니다")
	}
	input.Secrets[0].Key = input.Secrets[1].Key
	if _, _, err := PrepareDockerRevision(input); err == nil {
		t.Fatal("중복 시크릿 키가 허용됐습니다")
	}
}
