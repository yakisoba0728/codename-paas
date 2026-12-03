package kubernetes

import (
	"context"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// The connector proves its evidence again before it expires, and sooner after
// a round leaves a check unproved. A round, with its probe cleanup, ends
// before the evidence of the round before it expires.
const (
	evidenceRefresh  = 10 * time.Minute
	evidenceLifetime = 15 * time.Minute
	evidenceRetry    = time.Minute
	evidenceRound    = 4 * time.Minute
)

// evidenceProof holds the latest evidence the connector proved with its own
// ServiceAccount.
type evidenceProof struct {
	mu       sync.Mutex
	evidence Evidence
	stop     context.CancelFunc
	done     chan struct{}
}

// ProveEvidence proves the cluster evidence with the connector's own
// ServiceAccount before it returns, then again in the background until Close.
// Call it once, before the executor serves. Evidence a caller supplies in
// Config takes its place.
func (e *Executor) ProveEvidence(ctx context.Context) {
	if e.config.Evidence != nil || e.proof != nil {
		return
	}
	started := time.Now()
	proof := &evidenceProof{evidence: e.proveEvidence(ctx), done: make(chan struct{})}
	background, stop := context.WithCancel(context.WithoutCancel(ctx))
	proof.stop = stop
	e.proof = proof
	go proof.run(background, e, started)
}

// Close stops proving the cluster evidence once the round in flight ends.
func (e *Executor) Close() error {
	if e.proof != nil {
		e.proof.stop()
		<-e.proof.done
	}
	return nil
}

func (e *Executor) evidence(ctx context.Context) Evidence {
	switch {
	case e.config.Evidence != nil:
		return e.config.Evidence(ctx, e.config.Target)
	case e.proof != nil:
		return e.proof.current()
	}
	return Evidence{}
}

// proveEvidence runs one round of the checks the connector can prove itself.
// Ingress controller readiness stays unproved here.
func (e *Executor) proveEvidence(ctx context.Context) Evidence {
	now := time.Now()
	expires := now.Add(evidenceLifetime)
	ctx, cancel := context.WithTimeout(ctx, evidenceRound)
	defer cancel()
	return Evidence{
		ExpiresAt:             expires,
		RestrictedRBAC:        e.restrictedRBAC(ctx),
		CertificateReady:      e.hasAPIs(ctx, "/apis/cert-manager.io/v1", "certificates", "issuers", "clusterissuers"),
		SecretsEncrypted:      e.secretsEncrypted(ctx, now, expires),
		NetworkPolicyEnforced: e.networkPolicyEnforced(ctx),
	}
}

func (p *evidenceProof) run(ctx context.Context, e *Executor, started time.Time) {
	defer close(p.done)
	failures := 0
	for {
		var wait time.Duration
		wait, failures = nextProof(p.current(), e.config.Profile, failures, time.Since(started))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		started = time.Now()
		evidence := e.proveEvidence(ctx)
		p.mu.Lock()
		p.evidence = evidence
		p.mu.Unlock()
	}
}

func (p *evidenceProof) current() Evidence {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.evidence
}

// nextProof starts the next round the refresh interval after a complete round
// started. After an incomplete one it retries after a minute, doubling up to
// the refresh interval.
func nextProof(evidence Evidence, profile string, failures int, elapsed time.Duration) (time.Duration, int) {
	if len(evidence.unproved(profile, time.Now())) == 0 {
		return max(evidenceRefresh-elapsed, 0), 0
	}
	return min(evidenceRetry<<min(failures, 4), evidenceRefresh), failures + 1
}

func (evidence Evidence) unproved(profile string, now time.Time) []string {
	var fields []string
	for _, check := range []struct {
		field string
		ok    bool
	}{
		{"evidence_expiry", evidence.ExpiresAt.After(now)},
		{"network_policy", evidence.NetworkPolicyEnforced},
		{"secrets_encryption", evidence.SecretsEncrypted},
		{"restricted_rbac", evidence.RestrictedRBAC},
		{"cert_manager", evidence.CertificateReady},
		{"ingress_controller", profile != runtime.ProfileIngress || evidence.IngressControllerReady},
	} {
		if !check.ok {
			fields = append(fields, check.field)
		}
	}
	return fields
}
