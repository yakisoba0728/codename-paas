package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestAuthorityChecksIdentityAndCAValidity(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	const lifetime = 48 * time.Hour
	root, key, err := CreateRoot(now, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := New(root, key)
	if err != nil {
		t.Fatal(err)
	}
	peer := ports.PeerIdentity{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, AgentID: work.ID{3}, TargetID: work.ID{4}}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := [32]byte(public)
	expires := now.Add(lifetime / 2)
	issued, fingerprint, err := ca.Issue(peer, 1, 2, identity, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := x509.ParseCertificates(issued.ChainDER)
	if err != nil || len(chain) != 2 {
		t.Fatalf("invalid chain: %v", err)
	}
	peer.CertificateDigest = fingerprint
	leaf := chain[0].Raw
	if err := VerifyPeer(root, leaf, peer, 1, 2, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPeer(root, leaf, peer, 1, 3, now); err == nil {
		t.Fatal("certificate accepted across trust generations")
	}
	if err := VerifyPeer(root, leaf, peer, 1, 2, expires); err == nil {
		t.Fatal("expired certificate accepted")
	}
	peer.TargetID[0]++
	if err := VerifyPeer(root, leaf, peer, 1, 2, now); err == nil {
		t.Fatal("certificate accepted for a different target")
	}
	if _, _, err := ca.Issue(peer, 1, 2, identity, now, now.Add(lifetime+time.Second)); err == nil {
		t.Fatal("issued beyond CA validity")
	}
	if _, _, err := ca.Issue(peer, 1, 2, [32]byte{}, now, expires); err == nil {
		t.Fatal("issued to an empty key")
	}
}

func TestAuthorityRejectsUnusableRoot(t *testing.T) {
	now := time.Unix(1800000000, 0)
	if _, _, err := CreateRoot(now, 0); err == nil {
		t.Fatal("zero lifetime accepted")
	}
	der, key, err := CreateRoot(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key[0] ^= 1
	if _, err := New(der, key); err == nil {
		t.Fatal("inconsistent signing key accepted")
	}
	if err := VerifyPeer(nil, nil, ports.PeerIdentity{}, 1, 1, now); err == nil {
		t.Fatal("missing CA accepted")
	}
}
