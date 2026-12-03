package bootstrap

import (
	"context"
	"encoding/hex"

	"crypto/x509"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (a agentAuthorityTx) renew(ctx context.Context, req cpipc.AgentRequest) ([]byte, error) {
	message := new(agentwire.CertificateRenewal)
	if agentwire.Decode(req.Frame, message) != nil || !a.verifyReport(message, message.ReportProof, req.Session) {
		return nil, cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if state.Session != req.Session || state.Counter != message.ReportProof.JournalCounter {
		return nil, cpipc.ErrDenied
	}
	certs, err := x509.ParseCertificates(a.row.Certificate)
	if err != nil || len(certs) == 0 {
		return nil, cpipc.ErrDenied
	}
	trustGeneration, enrollment := work.Generation(a.row.Trust), work.Generation(a.row.Enrollment)
	roles := []work.AgentRole{work.RoleWorkload}
	peer := ports.AuthenticatedAgent{
		Peer: ports.PeerIdentity{
			InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, AgentID: a.scope.Agent,
			TargetID: a.row.Target, CertificateDigest: req.Fingerprint,
		}, EnrollmentGeneration: enrollment, Roles: roles,
	}
	node := trust.Identity{
		Target:  trust.Target{InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, TargetID: a.row.Target, Kind: trust.Server},
		AgentID: a.scope.Agent, Roles: roles, EnrollmentGeneration: enrollment, TrustGeneration: trustGeneration,
		PublicKey: a.row.PublicKey, SealingKeyID: a.row.SealID,
		Current: trust.Certificate{
			Certificate: ports.Certificate{ExpiresAt: a.row.ExpiresAt}, IssuedAt: certs[0].NotBefore,
			Fingerprint: req.Fingerprint, TrustGeneration: trustGeneration, EnrollmentGeneration: enrollment,
		},
	}
	binding := signer.ReportSession{
		Writer: trust.Signer, TargetID: a.row.Target, KeyID: hex.EncodeToString(a.row.KeyFingerprint[:]),
		Challenge: ports.SessionChallenge(work.SessionChallenge(req.Session)),
		Ref: ports.AgentSessionRef{AgentID: a.scope.Agent, SessionID: req.Session,
			TrustGeneration: trustGeneration, EnrollmentGeneration: enrollment},
	}
	result, err := signer.RenewCertificate(a.authority.issuer, peer, ports.SignedReport(ports.NewWirePayload(req.Frame)), node, binding, a.now)
	if err != nil {
		return nil, err
	}
	chain, err := x509.ParseCertificates(result.ChainDER)
	if err != nil || len(chain) == 0 {
		return nil, cpipc.ErrUnavailable
	}
	if err := a.tx.InsertCertificate(ctx, a.row, result.ChainDER, chain[0].SerialNumber.Bytes(), result.IssuedAt, result.ExpiresAt); err != nil {
		return nil, err
	}
	der := make([][]byte, len(chain))
	for i, cert := range chain {
		der[i] = cert.Raw
	}
	return agentwire.Encode(&agentwire.CertificateResult{
		CertificateChainDer: der, ExpiresAt: agentwire.Timestamp(result.ExpiresAt),
		EnrollmentGeneration: a.row.Enrollment, TrustGeneration: a.row.Trust,
	})
}
