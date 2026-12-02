package fixtures

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"
)

const (
	InstallationID = "10000000-0000-4000-8000-000000000000"
	OrganizationA  = "10000000-0000-4000-8000-000000000001"
	OrganizationB  = "10000000-0000-4000-8000-000000000002"
	ProjectA       = "10000000-0000-4000-8000-000000000003"
	ProjectB       = "10000000-0000-4000-8000-000000000004"
	EnvironmentA   = "10000000-0000-4000-8000-000000000005"
	EnvironmentB   = "10000000-0000-4000-8000-000000000006"
	OCIImage       = "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	Canary         = "codename-fixture-never-emit-7f9af5c8"
)

// CA creates an ephemeral synthetic CA for tests with an explicit validity epoch.
func CA(now time.Time) (*x509.Certificate, ed25519.PrivateKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Codename synthetic test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	return certificate, private, err
}
