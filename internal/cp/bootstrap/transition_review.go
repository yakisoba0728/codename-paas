package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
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

func startTransitionReview(ctx context.Context, endpoint cpipc.Endpoint, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	return cpipc.StartTransitionReview(ctx, endpoint, func(ctx context.Context, request ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
		if request.Scope.InstallationID != installation {
			return ports.TransitionAdoptionEvidence{}, cpipc.ErrDenied
		}
		result, err := store.ReviewTransition(ctx, request, verifyTransitionReview)
		if err != nil {
			return ports.TransitionAdoptionEvidence{}, cpipc.ErrDenied
		}
		return result, nil
	}, func(ctx context.Context, request ports.TransitionAdoptionConfirmation) error {
		if err := store.ConfirmTransition(ctx, installation, request, verifyTransitionReview); err != nil {
			return cpipc.ErrDenied
		}
		return nil
	})
}

func verifyTransitionReview(input postgres.TransitionReview) (ports.TransitionAdoptionEvidence, error) {
	evidence := input.Evidence
	now := time.Now().UTC()
	if input.Node.Target != evidence.Target || !slices.Equal(input.Node.RoleNames, []string{input.Role}) ||
		!now.Before(input.Node.ExpiresAt) || !now.Before(input.LeaseUntil) || input.Floor == 0 {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	var previous agentwire.ConnectorRevision
	var route work.RouteIntent
	var err error
	switch input.Role {
	case connectorRole:
		previous, err = agentwire.ReadConnectorRevision(input.PreviousInput)
		if err != nil || previous.Service != evidence.Resource ||
			(previous.Stage != runtime.KubernetesShift && previous.Stage != runtime.KubernetesRestart) {
			return ports.TransitionAdoptionEvidence{}, errcode.RUN002
		}
		evidence.PreviousRevision = previous.Expected
	case "edge":
		route, err = approvedTransitionRoute(input)
		if err != nil {
			return ports.TransitionAdoptionEvidence{}, err
		}
	default:
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	report, seen, digest := latestTransitionReport(input, now)
	if report == nil {
		return ports.TransitionAdoptionEvidence{}, errcode.RUN002
	}
	if input.Role == connectorRole {
		if seen.Revision == (work.ID{}) || (seen.Revision != previous.Revision && seen.Revision != previous.Expected) ||
			seen.Route != nil || seen.RouteTransition != nil || !agentwire.IsServingResourceObservation(report) {
			return ports.TransitionAdoptionEvidence{}, errcode.RUN002
		}
		evidence.Revision = seen.Revision
	} else {
		routeDigest, err := validateEdgeTransition(input, route, seen.RouteTransition, now)
		if err != nil {
			return ports.TransitionAdoptionEvidence{}, err
		}
		evidence.RouteDigest = routeDigest
	}
	evidence.Sequence, evidence.ObservedAt, evidence.Report = seen.Sequence, seen.ObservedAt, digest
	return evidence, nil
}

func latestTransitionReport(input postgres.TransitionReview, now time.Time) (*agentwire.Observation, runtime.ResourceReport, work.Digest) {
	evidence := input.Evidence
	challenge := work.SessionChallenge(evidence.Session)
	fingerprint := hex.EncodeToString(input.Node.KeyFingerprint[:])
	var latest *agentwire.Observation
	var selected runtime.ResourceReport
	var digest work.Digest
	for _, row := range input.Reports {
		report, err := agentwire.DecodeCommittedObservation(row.SigningBytes, row.Signature)
		if err != nil || !ed25519.Verify(input.Node.PublicKey[:], row.SigningBytes, row.Signature) ||
			report.GetReportProof().GetKeyId() != fingerprint || !bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) {
			continue
		}
		seen, err := agentwire.ParseResourceObservation(report, now)
		if err != nil || seen.Resource != evidence.Resource || seen.Agent != evidence.Agent || seen.Session != evidence.Session ||
			seen.Sequence < input.Floor || seen.Counter != evidence.Journal || uint64(seen.Generation) != evidence.Generation {
			continue
		}
		if seen.Sequence == selected.Sequence {
			return nil, runtime.ResourceReport{}, work.Digest{}
		}
		if seen.Sequence > selected.Sequence {
			latest, selected = report, seen
			hash := sha256.New()
			hash.Write(row.SigningBytes)
			hash.Write(row.Signature)
			copy(digest[:], hash.Sum(nil))
		}
	}
	return latest, selected, digest
}

func approvedTransitionRoute(input postgres.TransitionReview) (work.RouteIntent, error) {
	message := new(agentwire.WorkInput)
	e := input.Evidence
	if input.CheckBackend == nil || agentwire.Decode(input.PreviousInput, message) != nil {
		return work.RouteIntent{}, errcode.RUN002
	}
	action, err := agentwire.DecodeEdgeRoute(message, work.ResourceRef{ID: e.Resource,
		Generation: work.Generation(e.Generation), Fence: work.ResourceFence(e.Fence)})
	if err != nil || action.Remove || action.Intent.Group != input.RouteGroup ||
		action.Intent.Hostname != work.ApprovedHostname(input.RouteHostname) {
		return work.RouteIntent{}, errcode.RUN002
	}
	return action.Intent, nil
}

func validateEdgeTransition(input postgres.TransitionReview, approved work.RouteIntent, seen *runtime.RouteTransitionReport, now time.Time) (work.Digest, error) {
	expected, err := agentwire.RouteTransitionDigestForIntent(approved)
	if err != nil || seen == nil || seen.Digest != expected {
		return work.Digest{}, errcode.RUN002
	}
	for _, endpoint := range approved.Backends {
		proof, err := input.CheckBackend(endpoint)
		if err != nil || !matchesRouteWorkload(proof, endpoint, now) {
			return work.Digest{}, errcode.RUN002
		}
	}
	return expected, nil
}

func matchesRouteWorkload(proof postgres.RouteBackendReview, endpoint work.ApprovedEndpoint, now time.Time) bool {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil || proof.Node.Target != endpoint.Binding.Target || proof.Floor == 0 ||
		!now.Before(proof.Node.ExpiresAt) {
		return false
	}
	uplink := netip.AddrPortFrom(ip, endpoint.Port)
	challenge := work.SessionChallenge(proof.Session)
	fingerprint := hex.EncodeToString(proof.Node.KeyFingerprint[:])
	for _, row := range proof.Reports {
		report, err := agentwire.DecodeCommittedObservation(row.SigningBytes, row.Signature)
		if err != nil || report.GetReportProof().GetKeyId() != fingerprint ||
			!bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) ||
			!ed25519.Verify(proof.Node.PublicKey[:], row.SigningBytes, row.Signature) {
			continue
		}
		seen, err := agentwire.ParseWorkloadEvidence(report, now)
		if err == nil && !seen.Connector && seen.Ready && seen.Agent == proof.Agent && seen.Session == proof.Session &&
			seen.Operation == proof.Operation && seen.Step == proof.Step && seen.Resource == proof.Service &&
			seen.WorkDigest == proof.Work && uint64(seen.Generation) == proof.Generation && seen.Revision == endpoint.Binding.Revision &&
			seen.Uplink == uplink && seen.Counter == proof.Journal && seen.Sequence >= proof.Floor {
			return true
		}
	}
	return false
}
