package trust

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestIdentityBoundsCertificateOverlap(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	current := Certificate{
		Certificate: ports.Certificate{ExpiresAt: now.Add(time.Hour)}, IssuedAt: now,
		Fingerprint: work.Digest{1}, EnrollmentGeneration: 6, TrustGeneration: 7,
	}
	previous := current
	previous.Fingerprint = work.Digest{2}
	previous.OverlapUntil = now.Add(RenewalOverlap)
	node := Identity{
		Target:  Target{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, TargetID: work.ID{3}, Kind: Server},
		AgentID: work.ID{4}, EnrollmentGeneration: 6, TrustGeneration: 7, PublicKey: [32]byte{5},
		SealingKeyID: work.Digest{6}, Roles: []work.AgentRole{work.RoleWorkload, work.RoleEdge},
		Current: current, Previous: previous,
	}
	peer := ports.AuthenticatedAgent{
		Peer: ports.PeerIdentity{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID, AgentID: node.AgentID,
			TargetID: node.TargetID, CertificateDigest: current.Fingerprint},
		EnrollmentGeneration: node.EnrollmentGeneration, Roles: []work.AgentRole{work.RoleEdge, work.RoleWorkload},
	}
	if !node.Authorizes(peer, 7, now, false) {
		t.Fatal("current certificate denied")
	}
	peer.Peer.CertificateDigest = previous.Fingerprint
	if node.Authorizes(peer, 7, now, false) || node.Authorizes(peer, 7, previous.OverlapUntil, true) {
		t.Fatal("previous certificate accepted outside overlap")
	}
	if !node.Authorizes(peer, 7, now, true) {
		t.Fatal("previous certificate denied during overlap")
	}
	node.Previous.Revoked = true
	if node.Authorizes(peer, 7, now, true) || node.Authorizes(peer, 8, now, true) {
		t.Fatal("previous certificate accepted after revocation or epoch advance")
	}
}

func TestEnrollmentEvidenceChecksSourceAndBinding(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	scope := EnrollmentScope{
		Target: Target{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, TargetID: work.ID{3}, Kind: Cluster},
		Roles:  []work.AgentRole{work.RoleClusterConnector}, TrustGeneration: 3,
	}
	token := Token{Writer: API, EnrollmentID: work.ID{4}, Scope: scope, IssuedAt: now, ExpiresAt: now.Add(TokenLifetime)}
	if !token.Allows(scope, now) || token.Allows(scope, token.ExpiresAt) {
		t.Fatal("incorrect token lifetime")
	}
	wrong := scope
	wrong.Roles = []work.AgentRole{work.RoleClusterConnector, work.RoleClusterConnector}
	if token.Allows(wrong, now) || SameRoles(wrong.Roles, wrong.Roles) || SameRoles(nil, nil) {
		t.Fatal("invalid roles accepted")
	}
	approver, err := model.NewSubject(ports.SubjectID{5}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	ref := ports.EnrollmentRef{OperationID: ports.OperationID{6}, NodeID: work.ID{7}}
	request := Request{Writer: Signer, ID: token.EnrollmentID, Scope: scope, CSRDigest: work.Digest{8}, ExpiresAt: token.ExpiresAt}
	approval := Approval{
		Writer: API, EnrollmentID: request.ID, OperationID: ref.OperationID, AgentID: ref.NodeID, Scope: scope,
		CSRDigest: request.CSRDigest, Approver: approver, MFAChallengeID: ports.ChallengeID{9}, MFAConsumedAt: now,
		EnrollmentGeneration: 1, CertificateFingerprint: work.Digest{10}, SealingKeyID: work.Digest{11},
	}
	if !approval.Allows(request, ref, now) || !approval.AllowsReturn(ref, scope, ref.NodeID, 1, work.Digest{10}, work.Digest{11}, now) {
		t.Fatal("verified approval denied")
	}
	if approval.AllowsReturn(ref, scope, ref.NodeID, 1, work.Digest{10}, work.Digest{12}, now) {
		t.Fatal("different seal accepted")
	}
	approval.MFAConsumedAt = time.Time{}
	if approval.Allows(request, ref, now) || approval.AllowsReturn(ref, scope, ref.NodeID, 1, work.Digest{10}, work.Digest{11}, now) {
		t.Fatal("unconsumed MFA authorized issuance")
	}
}

func TestInstallationHoldCannotBeBypassedByWorkerState(t *testing.T) {
	state := InstallState{Writer: Recovery, Generation: 4}
	if err := state.Check(4); err != nil {
		t.Fatal(err)
	}
	state.Held = true
	if err := state.Check(4); !errors.Is(err, ErrHistoryRegressed) {
		t.Fatalf("hold was ignored: %v", err)
	}
	state.Writer = 99
	if err := state.Check(4); !errors.Is(err, ErrDenied) {
		t.Fatalf("untrusted state accepted: %v", err)
	}
}
