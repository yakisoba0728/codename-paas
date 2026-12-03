package signer

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestRestartSignatureRequiresApprovedOrdinal(t *testing.T) {
	a := WorkApproval{RuntimeAction: work.ActionEnsureRevision, RestartOrdinal: 43}
	a.Operation.Operation.Action = "planAppRestart"
	if !a.allowsRestart(restartInput(t, 43)) || a.allowsRestart(restartInput(t, 42)) || a.allowsRestart(restartInput(t, 0)) {
		t.Fatal("signer accepted an ordinal outside the restart approval")
	}
	a.RestartOrdinal = 0
	if a.allowsRestart(restartInput(t, 0)) {
		t.Fatal("signer accepted restart without an approved ordinal")
	}
}

func TestRestartRetiresOnlyAnOlderOrdinal(t *testing.T) {
	a := WorkApproval{RuntimeAction: work.ActionRetireRevision, RestartOrdinal: 43}
	a.Operation.Operation.Action = "planAppRestart"
	if !a.allowsRestart(retirementInput(t, 42)) || !a.allowsRestart(retirementInput(t, 0)) {
		t.Fatal("signer refused to retire the instance the restart replaced")
	}
	if a.allowsRestart(retirementInput(t, 43)) || a.allowsRestart(retirementInput(t, 44)) {
		t.Fatal("signer allowed a restart to retire the instance it started")
	}
	a.RuntimeAction = work.ActionSetReplicas
	if a.allowsRestart(retirementInput(t, 42)) {
		t.Fatal("signer allowed an action a restart never issues")
	}
}

func restartInput(t *testing.T, ordinal uint64) workcodec.SignerInput {
	t.Helper()
	input, _, err := workcodec.PrepareDockerRevision(workcodec.DockerRevisionInput{
		Application: work.ID{1}, Service: work.ID{2}, Revision: work.ID{3}, Placement: work.ID{4}, Slot: 1,
		Repository: "registry.example.com/example/app", ImageDigest: work.Digest{5}, Port: 8080, RestartOrdinal: ordinal,
	})
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func retirementInput(t *testing.T, ordinal uint64) workcodec.SignerInput {
	t.Helper()
	input, _, err := workcodec.PrepareDockerRetirement(workcodec.DockerRetirementInput{
		Application: work.ID{1}, Service: work.ID{2}, Revision: work.ID{3}, RestartOrdinal: ordinal, DrainTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return input
}
