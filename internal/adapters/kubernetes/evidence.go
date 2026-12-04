package kubernetes

import (
	"context"
	"log/slog"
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
	background, stop := context.WithCancel(context.WithoutCancel(ctx))
	proof := &evidenceProof{evidence: e.proveEvidence(ctx, background), stop: stop, done: make(chan struct{})}
	e.proof = proof
	slog.Info("커넥터는 RBAC 변경을 주기적으로 검사합니다", "recheck_interval", evidenceRefresh.String())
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
func (e *Executor) proveEvidence(ctx, lifetime context.Context) Evidence {
	now := time.Now()
	expires := now.Add(evidenceLifetime)
	ctx, cancel := context.WithTimeout(ctx, evidenceRound)
	defer cancel()
	guard, issue := e.verifyNamespaceRBAC(ctx, lifetime)
	evidence := Evidence{
		ExpiresAt: expires, RestrictedRBAC: issue == "", rbacIssue: issue, namespaceWatch: guard,
		CertificateReady: e.hasAPIs(ctx, "/apis/cert-manager.io/v1", "certificates", "issuers", "clusterissuers"),
		SecretsEncrypted: e.secretsEncrypted(ctx, now, expires),
	}
	if guard != nil && guard.valid() {
		evidence.NetworkPolicyEnforced = e.probeWithNamespaceWatch(ctx, guard.ctx.Done())
	}
	if guard != nil && !guard.valid() {
		guard.stop()
		evidence.namespaceWatch, evidence.RestrictedRBAC, evidence.rbacIssue = nil, false, rbacIncomplete
	}
	return evidence
}

func (e *Executor) probeWithNamespaceWatch(ctx context.Context, changed <-chan struct{}) bool {
	probe, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-changed:
			stop()
		case <-probe.Done():
		}
	}()
	return e.networkPolicyEnforced(probe)
}

func (p *evidenceProof) run(ctx context.Context, e *Executor, started time.Time) {
	defer close(p.done)
	failures := 0
	for {
		var wait time.Duration
		previous := p.current()
		wait, failures = nextProof(previous, e.config.Profile, failures, time.Since(started))
		var changed <-chan struct{}
		if previous.namespaceWatch != nil {
			changed = previous.namespaceWatch.ctx.Done()
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
		started = time.Now()
		evidence := e.proveEvidence(ctx, ctx)
		p.mu.Lock()
		p.evidence = evidence
		p.mu.Unlock()
		if previous.namespaceWatch != nil {
			previous.namespaceWatch.stop()
		}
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
	rbacIssue := evidence.rbacIssue
	if evidence.namespaceWatch != nil && !evidence.namespaceWatch.valid() {
		rbacIssue = rbacIncomplete
	}
	if rbacIssue == "" && !evidence.RestrictedRBAC {
		rbacIssue = "restricted_rbac"
	}
	var fields []string
	for _, check := range []struct {
		field string
		ok    bool
	}{
		{"evidence_expiry", evidence.ExpiresAt.After(now)},
		{rbacIssue, rbacIssue == ""},
		{"network_policy", evidence.NetworkPolicyEnforced},
		{"secrets_encryption", evidence.SecretsEncrypted},
		{"cert_manager", evidence.CertificateReady},
		{"ingress_controller", profile != runtime.ProfileIngress || evidence.IngressControllerReady},
	} {
		if !check.ok {
			fields = append(fields, check.field)
		}
	}
	return fields
}
