package bootstrap

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// Each rollout command of a new revision proposes one connector work. A
// restoration shifts from the approved revision back to the one it replaced.
func TestConnectorCommandsProposeTheirStage(t *testing.T) {
	desired, previous := releases.Revision{ID: work.ID{2}, Digest: work.Digest{2}}, releases.Revision{ID: work.ID{1}, Digest: work.Digest{1}}
	for _, test := range []struct {
		phase    releases.Phase
		action   work.ActionKind
		stage    runtime.KubernetesRevisionStage
		expected work.ID
		selected releases.Revision
	}{
		{releases.Prepare, work.ActionEnsureRevision, runtime.KubernetesPrepare, work.ID{}, desired},
		{releases.Shift, work.ActionEnsureRevision, runtime.KubernetesShift, previous.ID, desired},
		{releases.VerifyServing, work.ActionEnsureRevision, runtime.KubernetesShift, desired.ID, desired},
		{releases.RestoreSelector, work.ActionEnsureRevision, runtime.KubernetesShift, desired.ID, previous},
		{releases.Retire, work.ActionRetireRevision, 0, previous.ID, desired},
		{releases.Drain, 0, 0, work.ID{}, desired},
	} {
		cmd := releases.Command{Token: releases.Token{Phase: test.phase}, Desired: desired, Previous: previous, Retiring: previous}
		action, stage, expected := connectorCommand(cmd)
		if action != test.action || stage != test.stage || expected != test.expected || connectorSelection(cmd) != test.selected {
			t.Errorf("phase %d proposes %v %v expecting %v for %+v", test.phase, action, stage, expected, connectorSelection(cmd))
		}
	}
}
