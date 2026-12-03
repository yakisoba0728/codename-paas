package workcodec

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	BuilderRole  = agentv1.AgentRole_AGENT_ROLE_BUILDER
	RunBuildWork = agentv1.Action_ACTION_RUN_BUILD
)

type buildAction struct{ resource work.ResourceRef }

func (buildAction) Kind() work.ActionKind        { return work.ActionRunBuild }
func (a buildAction) Resource() work.ResourceRef { return a.resource }

func IsRunBuild(envelope *SignedEnvelope) bool {
	return envelope.GetRole() == BuilderRole && envelope.GetAction() == RunBuildWork
}

// BindRunBuild projects the resource binding for admission and terminal receipts.
// Source and destination credential binding is the responsibility of the build effect.
func BindRunBuild(envelope *SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if !IsRunBuild(envelope) || envelope.TargetKind != ServerTarget ||
		envelope.Scope != agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT ||
		CheckEnvelopeDigests(envelope) != nil || envelope.GetInput().GetRunBuild().GetArtifactId() != envelope.ResourceId {
		return runtime.VerifiedEnvelope{}, ErrWorkDenied
	}
	key, agent, resource, err := edgeRouteIDs(envelope)
	if err != nil || !runtime.ValidResource(resource) {
		return runtime.VerifiedEnvelope{}, ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: agent},
		work.TypedAction(buildAction{resource}), work.Digest(envelope.WorkDigest))
}
