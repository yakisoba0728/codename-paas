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
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (c sessionConfig) renewals(ctx context.Context, current tls.Certificate, next chan<- tls.Certificate) <-chan session.Renewal {
	requests := make(chan session.Renewal)
	go func() {
		defer close(requests)
		leaf := current.Leaf
		key := current.PrivateKey.(ed25519.PrivateKey)
		lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
		jitter, err := renewalJitter(lifetime)
		if err != nil {
			return
		}
		timer := time.NewTimer(time.Until(leaf.NotBefore.Add(lifetime/2 + jitter)))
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
			Install: func(ctx context.Context, result *workcodec.CertificateResult) error {
				verified, err := validateRenewal(current, key.Public().(ed25519.PublicKey), result)
				if err != nil {
					return err
				}
				leaf, err := x509.ParseCertificate(result.GetCertificateChainDer()[0])
				if err != nil {
					return session.ErrAuthority
				}
				if err := installCertificate(c.Certificate, verified); err != nil {
					return err
				}
				select {
				case next <- tls.Certificate{Certificate: result.GetCertificateChainDer(), PrivateKey: key, Leaf: leaf}:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			},
		}
		select {
		case requests <- req:
		case <-ctx.Done():
		}
	}()
	return requests
}

func renewalJitter(lifetime time.Duration) (time.Duration, error) {
	if lifetime <= 0 {
		return 0, session.ErrAuthority
	}
	limit := min(5*time.Minute, lifetime/8)
	jitter, err := rand.Int(rand.Reader, big.NewInt(int64(limit+1)))
	if err != nil {
		return 0, err
	}
	return time.Duration(jitter.Int64()), nil
}

type renewalRun func(ctx context.Context, cert tls.Certificate, replacement bool, ready func(context.Context) error, next chan<- tls.Certificate) error

type renewalConnection struct {
	cancel         context.CancelFunc
	ready          chan context.Context
	activate, done chan struct{}
	next           chan tls.Certificate
	err            error
}

// runRenewingSession keeps the previous transport open until the replacement
// receives its first work lease. The replacement starts reporting only after handoff.
func runRenewingSession(ctx context.Context, cert tls.Certificate, run renewalRun) error {
	active := startRenewalConnection(ctx, cert, false, run)
	close(active.activate)
	defer func() { active.stop() }()
	for {
		cert, err := active.nextCertificate(ctx)
		if err != nil || cert.Leaf == nil {
			return err
		}
		candidate, err := replacementConnection(ctx, cert, run, active)
		if err != nil {
			return err
		}
		active = candidate
		close(active.activate)
	}
}

func (c *renewalConnection) nextCertificate(ctx context.Context) (tls.Certificate, error) {
	select {
	case <-ctx.Done():
		return tls.Certificate{}, ctx.Err()
	case cert := <-c.next:
		return cert, nil
	case <-c.done:
		// Installation precedes publishing the replacement, even if the old stream closes.
		select {
		case cert := <-c.next:
			return cert, nil
		default:
			return tls.Certificate{}, c.err
		}
	}
}

// replacementConnection opens sessions with the renewed certificate until
// one is ready to take over from previous. It stops, like the node's
// reconnects (reconnectPolicy), when the CP refuses the candidate (a
// permission_denied end or a TLS refusal of its certificate) or the journal
// diverged; after any other failure it tries again at once, then
// after a pause that doubles up to the reconnect maximum and starts over
// after a candidate that lasted settled.
func replacementConnection(ctx context.Context, cert tls.Certificate, run renewalRun, previous *renewalConnection) (*renewalConnection, error) {
	return defaultReconnect.replacement(ctx, func() (*renewalConnection, error) {
		candidate := startRenewalConnection(ctx, cert, true, run)
		select {
		case <-ctx.Done():
			candidate.stop()
			return nil, ctx.Err()
		case ready := <-candidate.ready:
			if ready.Err() == nil {
				previous.stop()
				return candidate, nil
			}
		case <-candidate.done:
		}
		candidate.stop()
		return nil, candidate.err
	})
}

func (p reconnectPolicy) replacement(ctx context.Context, attempt func() (*renewalConnection, error)) (*renewalConnection, error) {
	delay := time.Duration(0)
	for {
		started := time.Now()
		candidate, err := attempt()
		if candidate != nil {
			return candidate, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if errors.Is(err, session.ErrDiverged) || session.Refused(err) {
			return nil, err
		}
		if time.Since(started) >= p.settled {
			delay = 0
		}
		if delay > 0 {
			// The reason is a fixed label, never the raw error.
			slog.WarnContext(ctx, "renewal candidate session ended; connecting again",
				"reason", session.FailureReason(err), "retry_in", delay)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		delay = min(max(2*delay, p.first), p.max)
	}
}

func startRenewalConnection(ctx context.Context, cert tls.Certificate, replacement bool, run renewalRun) *renewalConnection {
	ctx, cancel := context.WithCancel(ctx)
	connection := &renewalConnection{cancel: cancel, next: make(chan tls.Certificate, 1),
		ready: make(chan context.Context), activate: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(connection.done)
		connection.err = run(ctx, cert, replacement, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			select {
			case <-connection.activate:
				return ctx.Err()
			case <-ctx.Done():
				return ctx.Err()
			case connection.ready <- ctx:
			}
			select {
			case <-connection.activate:
				return ctx.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		}, connection.next)
	}()
	return connection
}

func (c *renewalConnection) stop() {
	c.cancel()
	<-c.done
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
