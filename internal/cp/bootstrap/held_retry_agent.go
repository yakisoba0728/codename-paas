package bootstrap

import (
	"context"
	"sync"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type heldRetryAgentKey struct{ org, agent work.ID }

type heldRetryHello struct {
	session      work.ID
	version      string
	capabilities []string
}

type heldRetryHelloState struct {
	pending, confirmed heldRetryHello
}

type heldRetryHellos struct {
	sync.Mutex
	nodes map[heldRetryAgentKey]heldRetryHelloState
}

func (v *heldRetryHellos) offer(org, agent, session work.ID, version string, capabilities []string) {
	if v == nil {
		return
	}
	v.Lock()
	defer v.Unlock()
	if v.nodes == nil {
		v.nodes = make(map[heldRetryAgentKey]heldRetryHelloState)
	}
	key := heldRetryAgentKey{org, agent}
	state := v.nodes[key]
	state.pending = heldRetryHello{session: session, version: version, capabilities: capabilities}
	v.nodes[key] = state
}

func (v *heldRetryHellos) confirm(org, agent, session work.ID) {
	if v == nil {
		return
	}
	v.Lock()
	defer v.Unlock()
	key := heldRetryAgentKey{org, agent}
	state := v.nodes[key]
	if state.pending.session == session && session != (work.ID{}) {
		v.nodes[key] = heldRetryHelloState{confirmed: state.pending}
	}
}

func (v *heldRetryHellos) allows(org, agent, session work.ID, action work.ActionKind) bool {
	if v == nil || session == (work.ID{}) {
		return false
	}
	v.Lock()
	hello := v.nodes[heldRetryAgentKey{org, agent}].confirmed
	v.Unlock()
	min, known := agentwire.HeldRetryRequirement(action)
	return known && hello.session == session && min.Allows(hello.version, hello.capabilities)
}

func (v *heldRetryHellos) check(ctx context.Context, store *postgres.Store, installation work.ID,
	request ports.HeldRetryAgentRequest) (bool, error) {
	if request.Scope.InstallationID != installation || request.Target == (work.ID{}) || request.Agent == (work.ID{}) {
		return false, cpipc.ErrDenied
	}
	session, err := store.HeldRetryAgentSession(ctx, request)
	if err != nil {
		return false, err
	}
	return v.allows(request.Scope.OrganizationID, request.Agent, session, request.Action), nil
}
