package agentwire

import (
	"crypto/x509"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
)

func CertificateScope(cert *x509.Certificate) (installation, org, agent work.ID, err error) {
	if cert == nil || len(cert.URIs) != 1 || cert.URIs[0].Scheme != "urn" {
		return work.ID{}, work.ID{}, work.ID{}, ErrTLS
	}
	parts := strings.Split(cert.URIs[0].Opaque, ":")
	if len(parts) != 8 || parts[0] != "codename" || parts[1] != "node" {
		return work.ID{}, work.ID{}, work.ID{}, ErrTLS
	}
	installation, first := work.ParseID(parts[2])
	org, second := work.ParseID(parts[3])
	agent, third := work.ParseID(parts[4])
	if first != nil || second != nil || third != nil {
		return work.ID{}, work.ID{}, work.ID{}, ErrTLS
	}
	return installation, org, agent, nil
}
