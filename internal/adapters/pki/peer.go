package pki

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type NodeLeaf struct {
	Peer                   ports.PeerIdentity
	Enrollment, Generation work.Generation
	PublicKey              ed25519.PublicKey
	Serial                 []byte
}

// ReadNodeLeaf parses the identity carried by a leaf. The caller must validate trust or match the issued DER record.
func ReadNodeLeaf(der []byte) (NodeLeaf, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil || len(leaf.URIs) != 1 || leaf.IsCA || leaf.SerialNumber.Sign() <= 0 ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return NodeLeaf{}, errInvalid
	}
	public, ok := leaf.PublicKey.(ed25519.PublicKey)
	fields := strings.Split(leaf.URIs[0].Opaque, ":")
	if !ok || len(fields) != 8 || fields[0] != "codename" || fields[1] != "node" {
		return NodeLeaf{}, errInvalid
	}
	var ids [4]work.ID
	for i, field := range fields[2:6] {
		id, err := work.ParseID(field)
		if err != nil || id == (work.ID{}) {
			return NodeLeaf{}, errInvalid
		}
		ids[i] = id
	}
	enrollment, enrollmentErr := strconv.ParseUint(fields[6], 10, 63)
	generation, generationErr := strconv.ParseUint(fields[7], 10, 63)
	peer := ports.PeerIdentity{InstallationID: ids[0], OrganizationID: ids[1], AgentID: ids[2], TargetID: ids[3], CertificateDigest: sha256.Sum256(der)}
	if enrollmentErr != nil || generationErr != nil || enrollment == 0 || generation == 0 ||
		leaf.URIs[0].String() != nodeURI(peer, work.Generation(enrollment), work.Generation(generation)).String() {
		return NodeLeaf{}, errInvalid
	}
	return NodeLeaf{Peer: peer, Enrollment: work.Generation(enrollment), Generation: work.Generation(generation),
		PublicKey: public, Serial: leaf.SerialNumber.Bytes()}, nil
}
