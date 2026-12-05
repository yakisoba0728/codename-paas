package bootstrap

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestHeldRetryAgentVersionBindsConfirmedHello(t *testing.T) {
	versions := &heldRetryHellos{}
	org, agent := work.ID{1}, work.ID{2}
	old, upgraded := work.ID{3}, work.ID{4}
	caps := []string{agentwire.EdgeRouteCapability}
	versions.offer(org, agent, old, "0.3.0", caps)
	versions.confirm(org, agent, old)
	if versions.allows(org, agent, old, work.ActionApplyRoute) {
		t.Fatal("legacy edge agent could retry a held effect")
	}
	versions.offer(org, agent, upgraded, agentwire.HeldRetryEdgeVersion, caps)
	if versions.allows(org, agent, upgraded, work.ActionApplyRoute) {
		t.Fatal("an unconfirmed hello authorized a retry")
	}
	versions.confirm(org, agent, upgraded)
	if !versions.allows(org, agent, upgraded, work.ActionApplyRoute) {
		t.Fatal("the confirmed edge hello did not authorize a retry")
	}
	if versions.allows(org, agent, old, work.ActionApplyRoute) || versions.allows(work.ID{5}, agent, upgraded, work.ActionApplyRoute) {
		t.Fatal("retry version escaped its session or organization")
	}
}
