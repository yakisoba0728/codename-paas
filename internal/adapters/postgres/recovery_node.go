package postgres

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type RecoveryNodeIdentity struct {
	Peer                   ports.PeerIdentity
	Enrollment, Generation work.Generation
	PublicKey              [ed25519.PublicKeySize]byte
}

// IssueRecoveryNode consumes an existing MFA-approved return request inside the
// same transaction that rechecks the recovery stage and installs the certificate.
func (store *Store) IssueRecoveryNode(ctx context.Context, request ports.RecoveryNodeRequest, caKey ed25519.PublicKey,
	issue func(RecoveryNodeIdentity) (ports.Certificate, error)) (ports.Certificate, error) {
	job := recovery.Job{Kind: recovery.ReapproveNode, Installation: request.Installation, Generation: request.TrustGeneration,
		Target: recovery.TargetRef{Kind: recovery.NodeTarget, Organization: request.Organization, ID: request.Agent}}
	if store.role != Signer || !job.Valid() || request.Enrollment == (work.ID{}) || len(caKey) != ed25519.PublicKeySize || issue == nil {
		return ports.Certificate{}, recovery.ErrRestore
	}
	var result ports.Certificate
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := sqlgen.New(tx)
		install, org := postgresID(request.Installation), postgresID(request.Organization)
		if err := queries.BindInstallation(ctx, install); err != nil {
			return err
		}
		if err := queries.BindIdentityOrganization(ctx, org); err != nil {
			return err
		}
		if err := queries.ShareTrustLock(ctx, install); err != nil {
			return err
		}
		if err := checkRecoveryJob(ctx, tx, job); err != nil {
			return err
		}
		if err := bindRecoveryNodeApproval(ctx, tx, queries, request); err != nil {
			return err
		}
		approved, err := loadRecoveryNodeApproval(ctx, tx, request, caKey)
		if err != nil {
			return err
		}
		result, err = completeRecoveryNode(ctx, tx, request, approved, caKey, issue)
		return err
	})
	if err != nil {
		return ports.Certificate{}, err
	}
	return result, nil
}

func bindRecoveryNodeApproval(ctx context.Context, tx pgx.Tx, queries *sqlgen.Queries, req ports.RecoveryNodeRequest) error {
	var approver work.ID
	err := tx.QueryRow(ctx, `SELECT approver_id FROM enrollment_decisions WHERE org_id=$1 AND enrollment_id=$2`,
		postgresID(req.Organization), postgresID(req.Enrollment)).Scan(&approver)
	if errors.Is(err, pgx.ErrNoRows) {
		return recovery.ErrRestore
	}
	if err != nil {
		return databaseError("could not bind recovery approver", err)
	}
	if err := queries.BindIdentitySubject(ctx, postgresID(approver)); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('app.recovery_enrollment_id',$1,true)`, req.Enrollment.String())
	return err
}

type recoveryNodeApproval struct {
	identity RecoveryNodeIdentity
	current  work.Generation
	delivery []byte
}

func loadRecoveryNodeApproval(ctx context.Context, tx pgx.Tx, req ports.RecoveryNodeRequest, caKey ed25519.PublicKey) (recoveryNodeApproval, error) {
	approval := recoveryNodeApproval{identity: RecoveryNodeIdentity{Peer: ports.PeerIdentity{InstallationID: req.Installation,
		OrganizationID: req.Organization, AgentID: req.Agent}, Generation: req.TrustGeneration}}
	var csr, fingerprint, csrDigest []byte
	err := tx.QueryRow(ctx, recoveryNodeApprovalSQL, postgresID(req.Organization), postgresID(req.Agent), postgresID(req.Enrollment),
		req.TrustGeneration, postgresID(req.Installation), []byte(caKey)).Scan(&approval.identity.Peer.TargetID,
		&approval.identity.Enrollment, &approval.current, &fingerprint, &csr, &csrDigest, &approval.delivery)
	if errors.Is(err, pgx.ErrNoRows) {
		return approval, recovery.ErrRestore
	}
	if err != nil {
		return approval, databaseError("could not load approved recovery enrollment", err)
	}
	parsed, err := x509.ParseCertificateRequest(csr)
	actual := sha256.Sum256(csr)
	if err != nil || parsed.CheckSignature() != nil || !bytes.Equal(actual[:], csrDigest) || !validRecoveredSealingKey(approval.delivery) {
		return approval, recovery.ErrRestore
	}
	public, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok {
		return approval, recovery.ErrRestore
	}
	publicDigest := sha256.Sum256(public)
	if !bytes.Equal(publicDigest[:], fingerprint) {
		return approval, recovery.ErrRestore
	}
	copy(approval.identity.PublicKey[:], public)
	return approval, nil
}

func validRecoveredSealingKey(raw []byte) bool {
	curve := ecdh.X25519()
	public, err := curve.NewPublicKey(raw)
	if err != nil {
		return false
	}
	// X25519 rejects low-order inputs when computing a shared secret.
	probe := [32]byte{1}
	private, err := curve.NewPrivateKey(probe[:])
	if err != nil {
		return false
	}
	secret, err := private.ECDH(public)
	clear(secret)
	return err == nil
}

const recoveryNodeApprovalSQL = `SELECT a.target_id,a.enrollment_generation,a.trust_generation,a.public_key_fingerprint,
	e.csr_der,e.csr_fingerprint,e.delivery_public_key
FROM agents a JOIN enrollments e ON (e.org_id,e.agent_id,e.target_id)=(a.org_id,a.id,a.target_id)
JOIN enrollment_decisions d ON (d.org_id,d.enrollment_id,d.approver_id,d.csr_fingerprint)=(e.org_id,e.id,e.request_approved_by,e.csr_fingerprint)
JOIN mfa_consumptions c ON c.challenge_id=d.mfa_challenge_id
JOIN human_sessions h ON h.id=c.session_id AND h.user_id=d.approver_id
JOIN memberships m ON (m.org_id,m.user_id)=(d.org_id,d.approver_id)
JOIN users u ON u.id=m.user_id
WHERE a.org_id=$1 AND a.id=$2 AND e.id=$3 AND e.trust_generation=$4
  AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL AND a.trust_generation<=$4
  AND e.phase='Approved' AND e.revoked_at IS NULL AND e.consumed_at IS NOT NULL AND e.expires_at>clock_timestamp()
  AND e.requested_roles=a.approved_roles AND e.request_approved_at=c.consumed_at AND c.consumed_at=d.mfa_at
  AND m.role='admin' AND m.revoked_at IS NULL AND h.trust_generation=$4 AND h.revoked_at IS NULL
  AND h.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND h.credential_generation=u.credential_generation
  AND EXISTS (SELECT FROM trust_keys k WHERE k.installation_id=$5 AND k.purpose='node-ca' AND k.public_key=$6
              AND k.trust_generation=$4 AND k.revoked_at IS NULL AND k.not_before<=clock_timestamp() AND k.expires_at>clock_timestamp())
FOR UPDATE OF a,e`

func completeRecoveryNode(ctx context.Context, tx pgx.Tx, request ports.RecoveryNodeRequest, approval recoveryNodeApproval,
	caKey ed25519.PublicKey, issue func(RecoveryNodeIdentity) (ports.Certificate, error)) (ports.Certificate, error) {
	org, agent := postgresID(request.Organization), postgresID(request.Agent)
	identity := approval.identity
	if approval.current == request.TrustGeneration {
		var cert ports.Certificate
		err := tx.QueryRow(ctx, `SELECT certificate_chain_der,expires_at FROM agent_certificates WHERE org_id=$1 AND agent_id=$2
			AND trust_generation=$3 AND enrollment_generation=$4 AND revoked_at IS NULL AND expires_at>clock_timestamp()`,
			org, agent, request.TrustGeneration, identity.Enrollment).Scan(&cert.ChainDER, &cert.ExpiresAt)
		return cert, databaseError("could not recover previously issued node certificate", err)
	}
	if identity.Enrollment >= math.MaxInt64 {
		return ports.Certificate{}, recovery.ErrRestore
	}
	identity.Enrollment++
	cert, err := issue(identity)
	if err != nil {
		return ports.Certificate{}, err
	}
	leaf, err := recoveryNodeLeaf(cert, identity.PublicKey, caKey)
	if err != nil {
		return ports.Certificate{}, err
	}
	if err := recordRecoveredNode(ctx, tx, request, approval.delivery, identity.Enrollment, cert, leaf); err != nil {
		return ports.Certificate{}, err
	}
	return cert, nil
}

func recoveryNodeLeaf(cert ports.Certificate, public [32]byte, caKey ed25519.PublicKey) (*x509.Certificate, error) {
	chain, err := x509.ParseCertificates(cert.ChainDER)
	if err != nil || len(chain) != 2 || !cert.ExpiresAt.Equal(chain[0].NotAfter) || chain[0].CheckSignatureFrom(chain[1]) != nil {
		return nil, recovery.ErrRestore
	}
	key, ok := chain[0].PublicKey.(ed25519.PublicKey)
	root, rootOK := chain[1].PublicKey.(ed25519.PublicKey)
	if !ok || !rootOK || !bytes.Equal(root, caKey) || !bytes.Equal(key, public[:]) || chain[0].SerialNumber.Sign() <= 0 || len(chain[0].SerialNumber.Bytes()) > 20 {
		return nil, recovery.ErrRestore
	}
	return chain[0], nil
}

func recordRecoveredNode(ctx context.Context, tx pgx.Tx, request ports.RecoveryNodeRequest, delivery []byte,
	enrollment work.Generation, cert ports.Certificate, leaf *x509.Certificate) error {
	org, agent := postgresID(request.Organization), postgresID(request.Agent)
	seal := sha256.Sum256(delivery)
	var used bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM agent_sealing_keys WHERE org_id=$1 AND key_id=$2)`, org, seal[:]).Scan(&used)
	if err != nil || used {
		return errors.Join(recovery.ErrRestore, err)
	}
	_, err = tx.Exec(ctx, `UPDATE agent_sealing_keys SET retired_at=clock_timestamp()
		WHERE org_id=$1 AND agent_id=$2 AND retired_at IS NULL AND revoked_at IS NULL`, org, agent)
	if err != nil {
		return databaseError("could not retire the restored node sealing key", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO agent_sealing_keys(org_id,agent_id,enrollment_generation,key_id,public_key)
		VALUES ($1,$2,$3,$4,$5)`, org, agent, enrollment, seal[:], delivery)
	if err != nil {
		return databaseError("could not bind the recovery sealing key", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO agent_certificates
		(org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at,activated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$7)`, org, agent, leaf.SerialNumber.Bytes(), request.TrustGeneration, enrollment,
		cert.ChainDER, leaf.NotBefore, cert.ExpiresAt)
	if err != nil {
		return databaseError("could not persist the recovered node certificate", err)
	}
	updated, err := tx.Exec(ctx, `UPDATE agents SET trust_generation=$3,enrollment_generation=$4,approved_at=clock_timestamp()
		WHERE org_id=$1 AND id=$2 AND revoked_at IS NULL AND trust_generation<$3`, org, agent, request.TrustGeneration, enrollment)
	if err != nil || updated.RowsAffected() != 1 {
		return errors.Join(recovery.ErrRestore, err)
	}
	return writeCheckpointAudit(ctx, tx, request.Installation, "restore.node-reapproved", map[string]any{
		"target": request.Agent, "organization": request.Organization, "trustGeneration": request.TrustGeneration,
		"enrollmentGeneration": enrollment, "certificateExpiry": cert.ExpiresAt.Format(time.RFC3339),
	})
}
