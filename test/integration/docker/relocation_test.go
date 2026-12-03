//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	nodeexec "github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/inventory"
	domainplacement "github.com/codename-dev/codename/internal/domain/placement"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/client"
)

func testControlPlaneRelocation(t *testing.T, ctx context.Context, host *client.Client, sourceName string, nodes [3]node, replicas [2]runtime.ResolvedPlacement, renderer *traefik.Renderer, intent runtime.RouteIntent, path string, allowed []runtime.EdgePeerRange) runtime.RouteIntent {
	t.Helper()
	current := replicas[1]
	before := onlyReplica(t, nodes[1], current, true)
	relay := must(nodes[1].engine.ContainerInspect(ctx, name(current)+"-uplink", client.ContainerInspectOptions{})).Container
	if len(relay.Mounts) != 1 || relay.Mounts[0].Name == "" {
		t.Fatal("workload uplink fixture has no private executable volume")
	}
	snapshot := relocationSnapshot(t, nodes)
	request := domainplacement.Request{PlacementID: work.ID{0x60}, Runtime: work.RuntimeDocker, Replicas: 2}
	operator := domainplacement.Relocation{Slot: 2, Destination: nodes[2].target}
	plan := must(domainplacement.ResolveRelocation(request, snapshot, operator))
	resource := current.Resource
	resource.Generation++
	resource.Fence++
	move := rollout.DockerRelocation{Placement: request, Move: operator, Approved: plan, Current: current, Resource: resource}
	stale := snapshot
	stale.Generation++
	_, err := move.Execute(ctx, stale, func(context.Context, runtime.TargetRef, runtime.DockerAction) (runtime.Receipt, error) {
		t.Fatal("relocation dispatched work after the approval's placement generation changed")
		return runtime.Receipt{}, nil
	})
	if !errors.Is(err, errcode.RES002) {
		t.Fatalf("stale manual relocation result: %v", err)
	}
	assertUnconfirmedRetirementBlocksMove(t, ctx, snapshot, move)
	source := snapshot.Assigned[1].HostID
	snapshot.Members[1].Eligible = false
	move.Move.ConfirmedLostHost = source
	move.Approved = must(domainplacement.ResolveRelocation(request, snapshot, move.Move))
	result := moveWithPausedSource(t, ctx, host, sourceName, nodes, snapshot, move)
	replacement := onlyReplica(t, nodes[2], current, true)
	if replacement.RevisionID != before.RevisionID || replacement.ImageDigest != before.ImageDigest || !replacement.Uplink.IsValid() {
		t.Fatalf("manual relocation did not retain the approved revision: %+v", replacement)
	}
	intent.Resource.Generation++
	intent.Resource.Fence++
	intent.Backends[1] = runtime.ApprovedEndpoint{Host: replacement.Uplink.Addr().String(), Port: replacement.Uplink.Port()}
	signed := signedEdgeRoute(t, ctx, nodes[0].target, intent, allowed)
	receipt := must(renderer.ApplySigned(ctx, signed))
	if receipt.PublicReadyAt.IsZero() {
		t.Fatal("approved relocation was not ready through the signed edge route")
	}
	observedRoute := must(renderer.Observe(ctx, intent.Resource))
	candidate := current
	candidate.Target, candidate.Resource = nodes[2].target, result.Resource
	if !rollout.ConfirmDockerServing(candidate, intent.Resource, result.ObservedAt, observe(t, nodes[2], candidate), observedRoute) {
		t.Fatal("edge and Docker observations did not jointly establish the relocated revision")
	}
	oldEndpoint := net.JoinHostPort(before.Uplink.Addr().String(), strconv.Itoa(int(before.Uplink.Port())))
	waitEdgeMembership(t, ctx, path, oldEndpoint, false, 15*time.Second)
	waitEdgeMembership(t, ctx, path, replacement.Uplink.String(), true, 30*time.Second)
	must(host.ContainerUnpause(ctx, sourceName, client.ContainerUnpauseOptions{}))
	must(move.RetireReturned(ctx, result, relocationGateway(t, nodes)))
	assertRetiredUplink(t, nodes[1], current, relay.Mounts[0].Name)
	waitEdgeMembership(t, ctx, path, oldEndpoint, false, 15*time.Second)
	t.Log("operator-confirmed source loss allowed fenced replacement while the old node was paused; the returned source was retired")
	return intent
}

func moveWithPausedSource(t *testing.T, ctx context.Context, host *client.Client, name string, nodes [3]node, snapshot domainplacement.Snapshot, move rollout.DockerRelocation) runtime.Receipt {
	t.Helper()
	must(host.ContainerPause(ctx, name, client.ContainerPauseOptions{}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = host.ContainerUnpause(cleanup, name, client.ContainerUnpauseOptions{})
	})
	publish := relocationGateway(t, nodes)
	result, err := move.Execute(ctx, snapshot, func(ctx context.Context, target runtime.TargetRef, action runtime.DockerAction) (runtime.Receipt, error) {
		if target != nodes[2].target || action.Kind() != work.ActionEnsureRevision {
			t.Fatal("work was sent to the paused source")
		}
		return publish(ctx, target, action)
	})
	check(t, err)
	return result
}

func relocationSnapshot(t *testing.T, nodes [3]node) domainplacement.Snapshot {
	t.Helper()
	snapshot := domainplacement.Snapshot{Generation: 4}
	for i, node := range nodes {
		capability := must(node.executor.Capabilities(node.ctx, node.target))
		host := work.ID{byte(80 + i)}
		snapshot.Members = append(snapshot.Members, domainplacement.Candidate{
			Target: inventory.Target{Ref: node.target, NodeID: host, Capabilities: capability}, Eligible: true,
		})
		if i < 2 {
			snapshot.Assigned = append(snapshot.Assigned, domainplacement.Slot{Number: uint32(i + 1), HostID: host, Target: node.target})
		}
	}
	return snapshot
}

func assertUnconfirmedRetirementBlocksMove(t *testing.T, ctx context.Context, snapshot domainplacement.Snapshot, move rollout.DockerRelocation) {
	t.Helper()
	var attempted []work.ActionKind
	_, err := move.Execute(ctx, snapshot, func(_ context.Context, _ runtime.TargetRef, action runtime.DockerAction) (runtime.Receipt, error) {
		attempted = append(attempted, action.Kind())
		return runtime.Receipt{Outcome: runtime.OutcomeUnknown}, nil
	})
	if !errors.Is(err, errcode.WORK002) || !slices.Equal(attempted, []work.ActionKind{work.ActionRetireRevision}) {
		t.Fatalf("dispatch moved an unconfirmed prior replica: actions=%v error=%v", attempted, err)
	}
}

func assertRetiredUplink(t *testing.T, n node, current runtime.ResolvedPlacement, scratch string) {
	t.Helper()
	if len(observe(t, n, current).Docker) != 0 {
		t.Fatal("retired replica was still observed")
	}
	volumes := must(n.engine.VolumeList(n.ctx, client.VolumeListOptions{}))
	for _, volume := range volumes.Items {
		if volume.Name == scratch {
			t.Fatal("retirement left the workload uplink executable volume")
		}
	}
}

func relocationGateway(t *testing.T, nodes [3]node) rollout.DockerRelocationDispatch {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	check(t, err)
	return func(ctx context.Context, target runtime.TargetRef, action runtime.DockerAction) (runtime.Receipt, error) {
		selected := slices.IndexFunc(nodes[:], func(n node) bool { return n.target == target })
		if selected < 0 {
			return runtime.Receipt{}, errcode.RES001
		}
		binder := nodeexec.DockerRevisionBinder{Target: target, Installation: installationID,
			Verify: func(_ context.Context, key string, message, signature []byte) error {
				if key != "fixture" || !ed25519.Verify(public, message, signature) {
					return workcodec.ErrWorkDenied
				}
				return nil
			}}
		verified, err := binder.Bind(ctx, signRelocation(t, private, action))
		if err != nil {
			return runtime.Receipt{}, err
		}
		return nodes[selected].executor.Apply(ctx, verified)
	}
}

func signRelocation(t *testing.T, key ed25519.PrivateKey, action runtime.DockerAction) *workcodec.SignedEnvelope {
	t.Helper()
	placement := action.Placement()
	resource := action.Resource()
	wire := &workcodec.SignedEnvelope{
		InstallationId: placement.Docker.InstallationID.String(), OrgId: placement.Docker.OrganizationID.String(),
		ProjectId: (work.ID{0x61}).String(), EnvironmentId: placement.Docker.EnvironmentID.String(),
		AgentId: placement.Target.AgentID.String(), TargetId: placement.Target.TargetID.String(),
		TargetKind: workcodec.ServerTarget, Role: workcodec.WorkloadRole, OperationId: (work.ID{0x62}).String(),
		ResourceId: resource.ID.String(), ResourceGeneration: uint64(resource.Generation), ResourceFence: uint64(resource.Fence),
		SigningFormat: 1, Scope: workcodec.EnvironmentWorkScope, KeyId: "fixture",
	}
	if action.Kind() == work.ActionRetireRevision {
		wire.Action, wire.Step = agentv1.Action_ACTION_RETIRE_REVISION, 1
		wire.Input = &agentv1.WorkInput{Action: &agentv1.WorkInput_RetireRevision{RetireRevision: &agentv1.RetireRevision{
			ApplicationId: placement.ApplicationID.String(), ServiceId: resource.ID.String(), RevisionId: placement.RevisionID.String(),
			PlacementId: (work.ID{0x60}).String(), Slot: 2, RestartOrdinal: placement.RestartOrdinal,
		}}}
	} else {
		wire.Action, wire.Step = agentv1.Action_ACTION_ENSURE_REVISION, 2
		wire.Input = &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{
			ApplicationId: placement.ApplicationID.String(), ServiceId: resource.ID.String(), RevisionId: placement.RevisionID.String(),
			PlacementId: (work.ID{0x60}).String(), Slot: 2,
			Image: &agentv1.ImageReference{Repository: placement.Docker.Repository, Digest: placement.ImageDigest[:]},
			Ports: []*agentv1.ServicePort{{Name: "http", Port: uint32(placement.Docker.Port), Protocol: "tcp"}},
		}}}
	}
	input := must(workcodec.InputDigest(wire.Input))
	wire.InputDigest = input[:]
	digest := must(workcodec.WorkDigest(wire))
	wire.WorkDigest = digest[:]
	wire.Signature = ed25519.Sign(key, must(workcodec.SigningInput(wire)))
	return wire
}
