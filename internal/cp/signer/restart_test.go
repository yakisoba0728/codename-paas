package signer

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRestartSignatureRequiresApprovedOrdinal(t *testing.T) {
	a := WorkApproval{RuntimeAction: work.ActionEnsureRevision, RestartOrdinal: 43}
	a.Operation.Operation.Action = "planAppRestart"
	if !a.allowsRestart(43) || a.allowsRestart(42) || a.allowsRestart(0) {
		t.Fatal("signer accepted an ordinal outside the restart approval")
	}
	a.RestartOrdinal = 0
	if a.allowsRestart(0) {
		t.Fatal("signer accepted restart without an approved ordinal")
	}
}
