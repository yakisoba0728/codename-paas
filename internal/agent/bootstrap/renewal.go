package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (c sessionConfig) renewals(ctx context.Context, reconnect context.CancelFunc, current tls.Certificate, key ed25519.PrivateKey) <-chan session.Renewal {
	requests := make(chan session.Renewal)
	go func() {
		defer close(requests)
		leaf := current.Leaf
		midpoint := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
		timer := time.NewTimer(time.Until(midpoint))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, new(x509.CertificateRequest), key)
		if err != nil {
			return
		}
		req := session.Renewal{
			Request: &workcodec.CertificateRenewal{CsrDer: csr, EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration},
			Install: func(_ context.Context, result *workcodec.CertificateResult) error {
				verified, err := validateRenewal(current, key.Public().(ed25519.PublicKey), result)
				if err != nil {
					return err
				}
				if err := installCertificate(c.Certificate, verified); err != nil {
					return err
				}
				reconnect()
				return nil
			},
		}
		select {
		case requests <- req:
		case <-ctx.Done():
		}
	}()
	return requests
}

func validateRenewal(current tls.Certificate, public ed25519.PublicKey, result *workcodec.CertificateResult) ([]byte, error) {
	if current.Leaf == nil || len(current.Leaf.URIs) != 1 || !result.GetExpiresAt().AsTime().After(current.Leaf.NotAfter) {
		return nil, session.ErrAuthority
	}
	return validateCertificateReplacement(current, public, current.Leaf.URIs[0].String(), result.GetCertificateChainDer(), result.GetExpiresAt().AsTime())
}

func validateCertificateReplacement(current tls.Certificate, public ed25519.PublicKey, uri string, chain [][]byte, expires time.Time) ([]byte, error) {
	if len(current.Certificate) < 2 {
		return nil, session.ErrAuthority
	}
	return validateIssuedCertificate(current.Certificate[len(current.Certificate)-1], public, uri, chain, expires)
}

// validateIssuedCertificate accepts a chain only for the node's own key and URI under the already trusted root.
func validateIssuedCertificate(rootDER []byte, public ed25519.PublicKey, uri string, chain [][]byte, expires time.Time) ([]byte, error) {
	if len(chain) < 2 {
		return nil, session.ErrAuthority
	}
	cert, err := x509.ParseCertificate(chain[0])
	if err != nil || len(cert.URIs) != 1 || cert.URIs[0].String() != uri || !cert.NotAfter.Equal(expires) || cert.IsCA {
		return nil, session.ErrAuthority
	}
	newKey, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !public.Equal(newKey) || !bytes.Equal(rootDER, chain[len(chain)-1]) {
		return nil, session.ErrAuthority
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, session.ErrAuthority
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	var output []byte
	for i, der := range chain {
		if i > 0 && i < len(chain)-1 {
			intermediate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, session.ErrAuthority
			}
			intermediates.AddCert(intermediate)
		}
		output = append(output, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, session.ErrAuthority
	}
	return output, nil
}

func installCertificate(path string, body []byte) error { return installFile(path, body, os.Rename) }

// installFile publishes a complete owner-only file; os.Link as publish refuses to replace an existing one.
func installFile(path string, body []byte, publish func(staged, path string) error) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return session.ErrAuthority
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".node-cert-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	_, err = file.Write(body)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := publish(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
