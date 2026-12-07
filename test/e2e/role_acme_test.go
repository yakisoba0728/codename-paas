//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
)

// roleACMEResolver is the Traefik certificate resolver the edge session names on every route it renders.
const roleACMEResolver = "fixture"

// roleCertificateObservation bounds the wait for a route report to carry the served leaf. Unchanged reports refresh
// every minute.
const roleCertificateObservation = 150 * time.Second

// roleACMEProbeSeconds bounds the edge agent's route probe while Traefik orders the route's first certificate.
const roleACMEProbeSeconds = 60

// roleACME is the stack's local ACME authority: Pebble and its challenge DNS on the stack's loopback address. The DNS
// answers every A query with that address, so Pebble's HTTP-01 validation reaches the edge's challenge entry point.
type roleACME struct {
	stack     *fullStack
	directory string
	address   string
	storage   string
	roots     *x509.CertPool
	rootPEM   []byte
	client    *http.Client
}

func (s *fullStack) startRoleACME(t *testing.T) *roleACME {
	t.Helper()
	address := s.address.String()
	dir := filepath.Join(s.dir, "acme")
	storage := filepath.Join(dir, "storage")
	require(t, os.MkdirAll(storage, 0o700))
	cert, key := s.lab.issue(address)
	defer clear(key)
	require(t, os.WriteFile(filepath.Join(dir, "server.pem"), cert, 0o644))
	require(t, os.WriteFile(filepath.Join(dir, "server.key"), key, 0o600))
	require(t, os.WriteFile(filepath.Join(dir, "ca.pem"), pemBlock("CERTIFICATE", s.lab.ca.Raw), 0o644))
	config := fmt.Sprintf(`{"pebble":{
	"listenAddress":%q,"managementListenAddress":%q,
	"certificate":"/fixture/server.pem","privateKey":"/fixture/server.key",
	"httpPort":5002,"tlsPort":5001,"keyAlgorithm":"ecdsa",
	"profiles":{"default":{"description":"Codename E2E-04 HTTP-01 fixture","validityPeriod":3600}}
}}`, net.JoinHostPort(address, "14000"), net.JoinHostPort(address, "15000"))
	require(t, os.WriteFile(filepath.Join(dir, "pebble.json"), []byte(config), 0o644))
	user := fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	isolated := []string{"-d", "--network", "host", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", user}
	s.removeOnCleanup("acme-dns")
	s.run(append(append(isolated, "--name", s.container("acme-dns")), pinnedImage(t, "pebble-challtestsrv"),
		"-defaultIPv4="+address, "-defaultIPv6=", "-dnsserver="+net.JoinHostPort(address, "8053"),
		"-management="+net.JoinHostPort(address, "8055"), "-doh=", "-http01=", "-https01=", "-tlsalpn01=")...)
	s.removeOnCleanup("acme-ca")
	s.run(append(append(isolated, "--name", s.container("acme-ca"), "-v", dir+":/fixture:ro",
		"-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_AUTHZREUSE=0", "-e", "PEBBLE_WFE_NONCEREJECT=0"),
		pinnedImage(t, "pebble"), "-config", "/fixture/pebble.json", "-dnsserver", net.JoinHostPort(address, "8053"))...)
	pool := x509.NewCertPool()
	pool.AddCert(s.lab.ca)
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	a := &roleACME{stack: s, directory: dir, address: address, storage: storage, roots: x509.NewCertPool(),
		client: &http.Client{Transport: transport, Timeout: 2 * time.Second}}
	s.wait("the Pebble issuing root", "acme-ca", func() bool {
		root, status, err := a.management(t.Context(), "/roots/0")
		if err != nil || status != http.StatusOK {
			return false
		}
		block, _ := pem.Decode(root)
		if block == nil {
			return false
		}
		issuer, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !issuer.IsCA {
			return false
		}
		a.roots.AddCert(issuer)
		a.rootPEM = root
		return true
	})
	return a
}

func (a *roleACME) management(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(a.address, "15000")+path, nil)
	if err != nil {
		return nil, 0, err
	}
	res, err := a.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return body, res.StatusCode, err
}

// traefikArgs give the edge Traefik the resolver the edge session names, ordering from the stack's Pebble over HTTP-01.
func (a *roleACME) traefikArgs() []string {
	resolver := "--certificatesresolvers." + roleACMEResolver + ".acme."
	return []string{"--entrypoints.challenge.address=" + net.JoinHostPort(a.address, "5002"),
		resolver + "email=acme@e2e.example.test", resolver + "caserver=https://" + net.JoinHostPort(a.address, "14000") + "/dir",
		resolver + "storage=/acme/acme.json", resolver + "httpchallenge.entrypoint=challenge"}
}

func (a *roleACME) traefikMounts() []string {
	return []string{"-v", a.storage + ":/acme", "-v", filepath.Join(a.directory, "ca.pem") + ":/acme-ca/ca.pem:ro",
		"-e", "LEGO_CA_CERTIFICATES=/acme-ca/ca.pem"}
}

// checkIssued proves that the certificate the edge served for the route is the one Pebble issued for its order: the
// chain verifies to Pebble's root and not to the lab CA, Pebble reports the serial valid, and Traefik's ACME store
// holds the same certificate for the route's host. It returns the leaf.
func (r *roleEdge) checkIssued(t *testing.T) *x509.Certificate {
	t.Helper()
	a := r.acme
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+r.public+"/", nil)
	require(t, err)
	req.Host = roleRouteHost
	res, err := r.client.Do(req)
	require(t, err)
	require(t, res.Body.Close())
	chain := res.TLS.PeerCertificates
	leaf := chain[0]
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: roleRouteHost, Roots: a.roots, Intermediates: intermediates})
	require(t, err)
	lab := x509.NewCertPool()
	lab.AddCert(a.stack.lab.ca)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: roleRouteHost, Roots: lab, Intermediates: intermediates}); err == nil {
		t.Fatal("the route certificate verifies to the pre-issued lab CA instead of the ACME issuer")
	}
	body, status, err := a.management(t.Context(), "/cert-status-by-serial/"+leaf.SerialNumber.Text(16))
	require(t, err)
	var issued struct{ Status string }
	if status != http.StatusOK || json.Unmarshal(body, &issued) != nil || issued.Status != "Valid" {
		t.Fatalf("Pebble has no valid issuance for serial %x: HTTP %d %s", leaf.SerialNumber, status, body)
	}
	if !a.stored(t, leaf) {
		t.Fatal("Traefik's ACME store holds no certificate for the route host that matches the served leaf")
	}
	return leaf
}

func (a *roleACME) stored(t *testing.T, leaf *x509.Certificate) bool {
	t.Helper()
	root, err := os.OpenRoot(a.storage)
	require(t, err)
	defer func() { require(t, root.Close()) }()
	data, err := root.ReadFile("acme.json")
	require(t, err)
	defer clear(data)
	var store map[string]struct {
		Certificates []struct {
			Domain      struct{ Main string }
			Certificate []byte
			Key         []byte
		}
	}
	require(t, json.Unmarshal(data, &store))
	found := false
	for _, cert := range store[roleACMEResolver].Certificates {
		clear(cert.Key)
		block, _ := pem.Decode(cert.Certificate)
		found = found || cert.Domain.Main == roleRouteHost && block != nil && bytes.Equal(block.Bytes, leaf.Raw)
	}
	return found
}

// waitCertificateExpiry waits until the product's route status reports the expiry of the leaf the edge served. The
// edge agent's verified route probe is the only source of that value (D-014, 2026-12-08).
func (r *deployTenant) waitCertificateExpiry(t *testing.T, route work.ID, leaf *x509.Certificate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), roleCertificateObservation)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var seen *time.Time
	for {
		var view server.Route
		decode(t, r.owner.get(t, "read route certificate expiry", r.environment+"/routes/"+route.String()), http.StatusOK, "route", &view)
		if view.Status != nil {
			seen = view.Status.CertificateExpiresAt
		}
		if seen != nil && seen.Equal(leaf.NotAfter) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("route status certificateExpiresAt is %v, the served leaf expires %s", seen, leaf.NotAfter.Format(time.RFC3339))
		case <-tick.C:
		}
	}
}
