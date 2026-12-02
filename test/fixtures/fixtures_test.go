package fixtures

import (
	"crypto/ed25519"
	"crypto/x509"
	"testing"
	"time"
)

func TestCA_SelfSignedAndEphemeral(t *testing.T) {
	now := time.Now()
	certificate, key, err := CA(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.CheckSignatureFrom(certificate); err != nil {
		t.Fatal(err)
	}
	public, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || !public.Equal(key.Public()) || !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!certificate.NotBefore.Before(now) || !certificate.NotAfter.After(now) {
		t.Fatal("invalid synthetic CA")
	}
	other, _, err := CA(now)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.SerialNumber.Cmp(other.SerialNumber) == 0 || public.Equal(other.PublicKey) {
		t.Fatal("synthetic CA reused material")
	}
}
