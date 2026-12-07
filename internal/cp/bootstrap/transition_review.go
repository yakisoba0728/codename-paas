package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const transitionSignerSocket = "CODENAME_TRANSITION_SIGNER_SOCKET"

func startTransitionReview(ctx context.Context, endpoint cpipc.Endpoint, store *postgres.Store, installation work.ID, versions *heldRetryHellos) (*cpipc.Server, error) {
	return cpipc.StartTransitionReview(ctx, endpoint, func(ctx context.Context, request ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
		if request.Scope.InstallationID != installation {
			return ports.TransitionAdoptionEvidence{}, cpipc.ErrDenied
		}
		result, err := store.ReviewTransition(ctx, request, verifyTransitionReview)
		if errors.Is(err, ports.ErrTransitionObservationPending) {
			return ports.TransitionAdoptionEvidence{}, ports.ErrTransitionObservationPending
		}
		if err != nil {
			return ports.TransitionAdoptionEvidence{}, cpipc.ErrDenied
		}
		return result, nil
	}, func(ctx context.Context, request ports.TransitionAdoptionConfirmation) error {
		err := store.ConfirmTransition(ctx, installation, request, verifyTransitionReview)
		if errors.Is(err, ports.ErrTransitionObservationPending) {
			return ports.ErrTransitionObservationPending
		}
		if err != nil {
			return cpipc.ErrDenied
		}
		return nil
	}, func(ctx context.Context, request ports.RouteTransitionCheck) error {
		if request.Scope.InstallationID != installation {
			return cpipc.ErrDenied
		}
		evidence := workEvidenceStore{installation: installation}
		if err := store.CheckRouteTransition(ctx, request, func(tx *postgres.SigningStepTx, history postgres.RouteTransitionHistory) error {
			return evidence.checkRouteChange(ctx, tx, request, history)
		}); err != nil {
			return cpipc.ErrDenied
		}
		return nil
	}, func(ctx context.Context, request ports.HeldRetryAgentRequest) (bool, error) {
		return versions.check(ctx, store, installation, request)
	}, func(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) error {
		if request.Scope.InstallationID != installation {
			return cpipc.ErrDenied
		}
		agreed, err := store.KubernetesRouteAgreed(ctx, request)
		if err != nil || !agreed {
			return cpipc.ErrDenied
		}
		return nil
	})
}

// errTransitionObservationPending still reads as E-RUN-002 to the signing paths
// that share this review; only the adoption review reports it apart.
var errTransitionObservationPending = fmt.Errorf("%w: %w", ports.ErrTransitionObservationPending, errcode.RUN002)

func verifyTransitionReview(input postgres.TransitionReview) (ports.TransitionAdoptionEvidence, error) {
	evidence := input.Evidence
	now := time.Now().UTC()
	if input.Node.Target != evidence.Target || !slices.Equal(input.Node.RoleNames, []string{input.Role}) ||
		!now.Before(input.Node.ExpiresAt) || !now.Before(input.LeaseUntil) || input.Floor == 0 {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	var previous agentwire.ConnectorRevision
	if input.Role == connectorRole {
		var err error
		previous, err = agentwire.ReadConnectorRevision(input.PreviousInput)
		if err != nil || previous.Service != evidence.Resource ||
			(previous.Stage != runtime.KubernetesShift && previous.Stage != runtime.KubernetesRestart) {
			return ports.TransitionAdoptionEvidence{}, errcode.RUN002
		}
		evidence.PreviousRevision = previous.Expected
	} else if input.Role != "edge" {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	report, seen, digest, pending := latestTransitionReport(input, now)
	if report == nil && pending {
		return ports.TransitionAdoptionEvidence{}, errTransitionObservationPending
	}
	if report == nil {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	if input.Role == connectorRole {
		if !matchesConnectorSelection(report, seen, previous, evidence.Generation) {
			return ports.TransitionAdoptionEvidence{}, errcode.RUN002
		}
		evidence.Revision = seen.Revision
	} else {
		if err := reviewRouteSelection(input, seen, now, &evidence); err != nil {
			return ports.TransitionAdoptionEvidence{}, err
		}
	}
	evidence.Sequence, evidence.ObservedAt, evidence.Report = seen.Sequence, seen.ObservedAt, digest
	return evidence, nil
}

func reviewRouteSelection(input postgres.TransitionReview, seen runtime.ResourceReport, now time.Time, evidence *ports.TransitionAdoptionEvidence) error {
	route, err := approvedTransitionRoute(input, uint64(seen.Generation))
	if err != nil {
		return err
	}
	verified, err := validateEdgeTransition(input, route, seen.RouteTransition, now)
	if err != nil {
		return err
	}
	evidence.RouteDigest, evidence.RouteWorkloads = verified.Digest, verified.Workloads
	evidence.RouteWorkloadReports, evidence.RouteWorkloadAgents = verified.Reports, verified.Agents
	evidence.RouteGeneration, evidence.RouteGroup, evidence.RouteHostname = uint64(seen.Generation), route.Group, string(route.Hostname)
	evidence.Revision, evidence.Placement, evidence.RestartOrdinal = verified.Revision, verified.Placement, verified.Ordinal
	if prior, err := approvedTransitionRoute(input, input.PrecedingRouteGeneration); err == nil {
		evidence.PreviousRouteGeneration = input.PrecedingRouteGeneration
		if digest, err := agentwire.RouteTransitionDigestForIntent(prior); err == nil {
			evidence.PreviousRouteDigest = digest
		}
	}
	return nil
}

func matchesConnectorSelection(report *agentwire.Observation, seen runtime.ResourceReport, previous agentwire.ConnectorRevision, generation uint64) bool {
	return seen.Revision != (work.ID{}) &&
		(seen.Revision == previous.Expected || (seen.Revision == previous.Revision && uint64(seen.Generation) == generation)) &&
		seen.Route == nil && seen.RouteTransition == nil && agentwire.IsServingResourceObservation(report)
}

// latestTransitionReport selects the newest current-session report at the
// floor. pending reports that nothing was selected only because every stored
// report of the current session and key is below the floor or carries another
// journal counter, or because none is stored yet: the worker stores reports
// after the signer commits the heartbeat floor that covers them.
func latestTransitionReport(input postgres.TransitionReview, now time.Time) (*agentwire.Observation, runtime.ResourceReport, work.Digest, bool) {
	evidence := input.Evidence
	challenge := work.SessionChallenge(evidence.Session)
	fingerprint := hex.EncodeToString(input.Node.KeyFingerprint[:])
	var latest *agentwire.Observation
	var selected runtime.ResourceReport
	var digest work.Digest
	pending := true
	for _, row := range input.Reports {
		report, err := agentwire.DecodeCommittedObservation(row.SigningBytes, row.Signature)
		if err != nil || !ed25519.Verify(input.Node.PublicKey[:], row.SigningBytes, row.Signature) ||
			report.GetReportProof().GetKeyId() != fingerprint || !bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) {
			pending = false
			continue
		}
		seen, err := agentwire.ParseResourceObservation(report, now)
		if err != nil || seen.Resource != evidence.Resource || seen.Agent != evidence.Agent || seen.Session != evidence.Session ||
			(input.Role == connectorRole && uint64(seen.Generation) > evidence.Generation) {
			pending = false
			continue
		}
		if seen.Sequence < input.Floor || seen.Counter != evidence.Journal {
			continue
		}
		if seen.Sequence == selected.Sequence {
			return nil, runtime.ResourceReport{}, work.Digest{}, false
		}
		if seen.Sequence > selected.Sequence {
			latest, selected = report, seen
			hash := sha256.New()
			hash.Write(row.SigningBytes)
			hash.Write(row.Signature)
			copy(digest[:], hash.Sum(nil))
		}
	}
	return latest, selected, digest, latest == nil && pending
}

func approvedTransitionRoute(input postgres.TransitionReview, generation uint64) (work.RouteIntent, error) {
	message := new(agentwire.WorkInput)
	e := input.Evidence
	raw := input.PreviousInput
	if generation != e.Generation {
		if generation != input.PrecedingRouteGeneration || generation == 0 || generation >= e.Generation {
			return work.RouteIntent{}, errcode.RUN002
		}
		raw = input.PrecedingRoute
	}
	if input.CheckBackend == nil || agentwire.Decode(raw, message) != nil {
		return work.RouteIntent{}, errcode.RUN002
	}
	action, err := agentwire.DecodeEdgeRoute(message, work.ResourceRef{ID: e.Resource,
		Generation: work.Generation(generation), Fence: work.ResourceFence(e.Fence)})
	if err != nil || action.Remove || action.Intent.Group != input.RouteGroup ||
		action.Intent.Hostname != work.ApprovedHostname(input.RouteHostname) {
		return work.RouteIntent{}, errcode.RUN002
	}
	return action.Intent, nil
}

type verifiedTransitionRoute struct {
	Digest, Workloads, Reports work.Digest
	Revision, Placement        work.ID
	Ordinal                    uint64
	Agents                     string
}

func validateEdgeTransition(input postgres.TransitionReview, approved work.RouteIntent, seen *runtime.RouteTransitionReport, now time.Time) (verifiedTransitionRoute, error) {
	expected, err := agentwire.RouteTransitionDigestForIntent(approved)
	if err != nil || seen == nil || seen.Digest != expected {
		return verifiedTransitionRoute{}, errcode.RUN002
	}
	result := verifiedTransitionRoute{Digest: expected}
	hash, reports := sha256.New(), sha256.New()
	agents := make([]string, 0, len(approved.Backends))
	for i, endpoint := range approved.Backends {
		proof, err := input.CheckBackend(endpoint)
		if err != nil {
			return verifiedTransitionRoute{}, errcode.RUN002
		}
		selected, signed := matchRouteWorkload(proof, endpoint, now)
		if selected == nil {
			return verifiedTransitionRoute{}, errcode.RUN002
		}
		sum, err := agentwire.DockerServingInstanceDigest(selected)
		if err != nil {
			return verifiedTransitionRoute{}, errcode.RUN002
		}
		hash.Write(proof.Agent[:])
		hash.Write(proof.Session[:])
		hash.Write(sum[:])
		reports.Write(signed[:])
		agents = append(agents, proof.Agent.String())
		if i == 0 {
			result.Revision, result.Placement, result.Ordinal = endpoint.Binding.Revision, endpoint.Binding.Placement, selected.GetRestartOrdinal()
		} else if result.Revision != endpoint.Binding.Revision || result.Placement != endpoint.Binding.Placement || result.Ordinal != selected.GetRestartOrdinal() {
			// A complete multi-revision pool can be recorded without claiming a single serving revision.
			result.Revision, result.Placement, result.Ordinal = work.ID{}, work.ID{}, 0
		}
	}
	copy(result.Workloads[:], hash.Sum(nil))
	copy(result.Reports[:], reports.Sum(nil))
	slices.Sort(agents)
	result.Agents = strings.Join(slices.Compact(agents), ",")
	return result, nil
}

func matchRouteWorkload(proof postgres.RouteBackendReview, endpoint work.ApprovedEndpoint, now time.Time) (*agentwire.DockerServingRevision, work.Digest) {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil || proof.Node.Target != endpoint.Binding.Target || proof.Floor == 0 || proof.ReadWork == nil ||
		!now.Before(proof.Node.ExpiresAt) || !now.Before(proof.LeaseUntil) {
		return nil, work.Digest{}
	}
	uplink := netip.AddrPortFrom(ip, endpoint.Port).String()
	report, seen, signed, _ := latestTransitionReport(postgres.TransitionReview{Node: proof.Node, Floor: proof.Floor,
		Reports: proof.Reports, Evidence: ports.TransitionAdoptionEvidence{Agent: proof.Agent, Session: proof.Session,
			Journal: proof.Journal, TransitionAdoptionRequest: ports.TransitionAdoptionRequest{Resource: proof.Service}}}, now)
	if !seen.DockerServing {
		return nil, work.Digest{}
	}
	selected := dockerInstanceAt(report, uplink)
	if selected == nil || selected.RevisionId != endpoint.Binding.Revision.String() ||
		selected.PlacementId != endpoint.Binding.Placement.String() || selected.Slot != proof.Slot ||
		!bytes.Equal(selected.ImageDigest, proof.Placed.ImageDigest[:]) {
		return nil, work.Digest{}
	}
	if !matchesBackendPermit(proof, selected) {
		return nil, work.Digest{}
	}
	return selected, signed
}

func dockerInstanceAt(report *agentwire.Observation, uplink string) *agentwire.DockerServingRevision {
	var selected *agentwire.DockerServingRevision
	for _, candidate := range report.GetResources()[0].GetDockerServingRevisions() {
		if candidate.PrivateUplink != uplink {
			continue
		}
		if selected != nil {
			return nil
		}
		selected = candidate
	}
	return selected
}

func matchesBackendPermit(proof postgres.RouteBackendReview, selected *agentwire.DockerServingRevision) bool {
	port := proof.Placed.Port
	if port == 0 || port > 65535 {
		return false
	}
	permits, err := proof.ReadWork(selected.AppliedGeneration)
	if err != nil {
		return false
	}
	for _, permit := range permits {
		if ref := selected.AppliedWork; ref != nil && (ref.OperationId != permit.Operation.String() ||
			ref.Step != uint32(permit.Step) || !bytes.Equal(ref.WorkDigest, permit.Digest[:])) {
			continue
		}
		msg := new(agentwire.WorkInput)
		if agentwire.Decode(permit.Input, msg) != nil {
			continue
		}
		revision := msg.GetEnsureRevision()
		spec := runtime.DockerSpecDigest(proof.Placed.Repository, proof.Placed.ImageDigest, uint16(port),
			selected.GetRestartOrdinal(), 0, nil)
		if revision.GetServiceId() == proof.Service.String() && revision.GetRevisionId() == selected.RevisionId &&
			revision.GetPlacementId() == selected.PlacementId && revision.GetSlot() == selected.Slot &&
			revision.GetRestartOrdinal() == selected.GetRestartOrdinal() &&
			bytes.Equal(revision.GetImage().GetDigest(), selected.ImageDigest) &&
			bytes.Equal(selected.SpecDigest, spec[:]) &&
			revision.GetImage().GetRepository() == proof.Placed.Repository &&
			len(revision.GetPorts()) == 1 && revision.GetPorts()[0].GetPort() == port {
			return true
		}
	}
	return false
}
