package pki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errInvalid = errors.New("invalid node PKI material")

type Authority struct {
	root *x509.Certificate
	key  ed25519.PrivateKey
}

func New(rootDER []byte, key ed25519.PrivateKey) (*Authority, error) {
	root, err := x509.ParseCertificate(bytes.Clone(rootDER))
	if err != nil || len(key) != ed25519.PrivateKeySize || !root.IsCA ||
		!root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!key.Equal(ed25519.NewKeyFromSeed(key.Seed())) || !key.Public().(ed25519.PublicKey).Equal(root.PublicKey) || root.CheckSignatureFrom(root) != nil {
		return nil, errInvalid
	}
	return &Authority{root: root, key: bytes.Clone(key)}, nil
}

func CreateRoot(now time.Time, lifetime time.Duration) ([]byte, ed25519.PrivateKey, error) {
	if lifetime <= 0 {
		return nil, nil, errInvalid
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Codename node CA"},
		NotBefore: now, NotAfter: now.Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	return der, key, err
}

func serialNumber() (*big.Int, error) {
	var value [20]byte
	if _, err := rand.Read(value[:]); err != nil {
		return nil, err
	}
	value[0] &= 0x7f
	value[len(value)-1] |= 1
	return new(big.Int).SetBytes(value[:]), nil
}

func nodeURI(peer ports.PeerIdentity, enrollment, generation work.Generation) *url.URL {
	return &url.URL{Scheme: "urn", Opaque: strings.Join([]string{
		"codename", "node", peer.InstallationID.String(), peer.OrganizationID.String(),
		peer.AgentID.String(), peer.TargetID.String(), strconv.FormatUint(uint64(enrollment), 10),
		strconv.FormatUint(uint64(generation), 10),
	}, ":")}
}

func (a *Authority) Issue(peer ports.PeerIdentity, enrollment, generation work.Generation, key [32]byte, now, expires time.Time) (ports.Certificate, work.Digest, error) {
	now, expires = now.UTC().Truncate(time.Second), expires.UTC().Truncate(time.Second)
	if peer.InstallationID == (work.ID{}) || peer.OrganizationID == (work.ID{}) ||
		peer.AgentID == (work.ID{}) || peer.TargetID == (work.ID{}) || enrollment == 0 || generation == 0 ||
		key == ([32]byte{}) || now.Before(a.root.NotBefore) || expires.After(a.root.NotAfter) || !expires.After(now) {
		return ports.Certificate{}, work.Digest{}, errInvalid
	}
	serial, err := serialNumber()
	if err != nil {
		return ports.Certificate{}, work.Digest{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now, NotAfter: expires, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{nodeURI(peer, enrollment, generation)},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, template, a.root, ed25519.PublicKey(key[:]), a.key)
	if err != nil {
		return ports.Certificate{}, work.Digest{}, err
	}
	chain := append(leaf, a.root.Raw...)
	return ports.Certificate{ChainDER: chain, ExpiresAt: expires}, sha256.Sum256(leaf), nil
}

// VerifyPeer binds the authenticated node's leaf to the expected URI and generation.
func VerifyPeer(rootDER, leafDER []byte, peer ports.PeerIdentity, enrollment, generation work.Generation, now time.Time) error {
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return errInvalid
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0].String() != nodeURI(peer, enrollment, generation).String() ||
		peer.CertificateDigest != sha256.Sum256(leafDER) || !now.Before(leaf.NotAfter) {
		return errInvalid
	}
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return errInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}
