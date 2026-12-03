package gateway

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const (
	inventoryReportInterval = 5 * time.Second
	inventoryDropWindow     = time.Minute
	inventoryAuditWindow    = time.Hour
	inventoryStrikeLimit    = 16
	inventoryTrackedAgents  = 8192
)

type inventoryBucket struct{ next time.Time }

func (b *inventoryBucket) allow(now time.Time) bool {
	if now.Before(b.next.Add(-inventoryReportInterval)) {
		return false
	}
	if b.next.Before(now) {
		b.next = now
	}
	b.next = b.next.Add(inventoryReportInterval)
	return true
}

type inventorySession struct {
	bucket   inventoryBucket
	fallback inventoryAgent
	strikes  int
}

type inventoryAuditWindowState struct {
	until      time.Time
	suppressed uint32
}

type inventoryAgent struct {
	bucket   inventoryBucket
	audits   [runtime.InventoryInboxLimit]inventoryAuditWindowState
	loggedAt time.Time
	dropped  int
}

func (a *inventoryAgent) idle(now time.Time) bool {
	if now.Before(a.bucket.next.Add(inventoryDropWindow)) || now.Before(a.loggedAt.Add(inventoryDropWindow)) {
		return false
	}
	for _, window := range a.audits {
		if now.Before(window.until.Add(inventoryAuditWindow)) {
			return false
		}
	}
	return true
}

type inventoryOrganization struct {
	agents         map[string]*inventoryAgent
	capacityLogged time.Time
}

type inventoryLimits struct {
	mu            sync.Mutex
	organizations map[string]*inventoryOrganization
	pruneAt       time.Time
}

type inventorySuppression struct {
	organization, agent string
	reason              runtime.InventoryRejectionReason
	count               uint32
}

func (a *inventoryAgent) takeSuppressions(org, agent string, now time.Time, closing bool) []inventorySuppression {
	var pending []inventorySuppression
	for i := range a.audits {
		window := &a.audits[i]
		if window.suppressed == 0 || (!closing && now.Before(window.until)) {
			continue
		}
		pending = append(pending, inventorySuppression{org, agent, runtime.InventoryRejectionReason(i + 1), window.suppressed})
		window.suppressed = 0
	}
	return pending
}

func (l *inventoryLimits) prune(now time.Time) []inventorySuppression {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.pruneAt) {
		return nil
	}
	var pending []inventorySuppression
	for orgID, org := range l.organizations {
		for id, agent := range org.agents {
			if agent.idle(now) {
				pending = append(pending, agent.takeSuppressions(orgID, id, now, true)...)
				delete(org.agents, id)
			}
		}
		if len(org.agents) == 0 {
			delete(l.organizations, orgID)
		}
	}
	l.pruneAt = now.Add(inventoryDropWindow)
	return pending
}

func (l *inventoryLimits) agent(scope Scope) (*inventoryOrganization, *inventoryAgent) {
	org := l.organizations[scope.Organization]
	if org == nil {
		if l.organizations == nil {
			l.organizations = make(map[string]*inventoryOrganization)
		}
		org = &inventoryOrganization{agents: make(map[string]*inventoryAgent)}
		l.organizations[scope.Organization] = org
	}
	agent := org.agents[scope.Agent]
	if agent == nil && len(org.agents) < inventoryTrackedAgents {
		agent = new(inventoryAgent)
		org.agents[scope.Agent] = agent
	}
	return org, agent
}

func (l *inventoryLimits) admit(scope Scope, session *inventorySession, now time.Time) (allowed bool, dropped int, capacity bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	org, agent := l.agent(scope)
	tracked := agent != nil
	if !tracked {
		agent = &session.fallback
		if !now.Before(org.capacityLogged.Add(inventoryDropWindow)) {
			org.capacityLogged, capacity = now, true
		}
	}
	if session.bucket.allow(now) && (!tracked || agent.bucket.allow(now)) {
		session.strikes = 0
		return true, agent.flushDrops(now), capacity
	}
	session.strikes++
	agent.dropped++
	if session.strikes == inventoryStrikeLimit || !agent.loggedAt.IsZero() {
		return false, agent.flushDrops(now), capacity
	}
	return false, 0, capacity
}

func (a *inventoryAgent) flushDrops(now time.Time) int {
	if a.dropped == 0 || now.Before(a.loggedAt.Add(inventoryDropWindow)) {
		return 0
	}
	dropped := a.dropped
	a.loggedAt, a.dropped = now, 0
	return dropped
}

func (l *inventoryLimits) audit(scope Scope, session *inventorySession, reason runtime.InventoryRejectionReason, now time.Time) (bool, uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, agent := l.agent(scope)
	if agent == nil {
		agent = &session.fallback
	}
	window := &agent.audits[reason-1]
	if now.Before(window.until) {
		if window.suppressed < math.MaxUint32 {
			window.suppressed++
		}
		return false, 0
	}
	suppressed := window.suppressed
	*window = inventoryAuditWindowState{until: now.Add(inventoryAuditWindow)}
	return true, suppressed
}

func (l *inventoryLimits) restoreAudit(scope Scope, session *inventorySession, reason runtime.InventoryRejectionReason,
	now time.Time, suppressed uint32,
) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, agent := l.agent(scope)
	if agent == nil {
		agent = &session.fallback
	}
	window := &agent.audits[reason-1]
	if window.until.Equal(now.Add(inventoryAuditWindow)) {
		window.until = now
	}
	window.suppressed = uint32(min(uint64(math.MaxUint32), uint64(window.suppressed)+uint64(suppressed)+1))
}

func (l *inventoryLimits) takeSuppressions(scope Scope, session *inventorySession, now time.Time, closing bool) []inventorySuppression {
	l.mu.Lock()
	defer l.mu.Unlock()
	pending := session.fallback.takeSuppressions(scope.Organization, scope.Agent, now, closing)
	if org := l.organizations[scope.Organization]; org != nil {
		if agent := org.agents[scope.Agent]; agent != nil {
			pending = append(pending, agent.takeSuppressions(scope.Organization, scope.Agent, now, closing)...)
		}
	}
	return pending
}

func logInventorySuppressions(ctx context.Context, pending []inventorySuppression) {
	for _, summary := range pending {
		slog.WarnContext(ctx, "Kubernetes inventory rejection summary",
			"organization_id", summary.organization, "agent_id", summary.agent, "reason", summary.reason.String(),
			"suppressed_reports", summary.count)
	}
}

func (g *Gateway) flushInventoryAudits(ctx context.Context, l live, state *inventorySession, now time.Time, closing bool) {
	logInventorySuppressions(ctx, g.inventoryLimits.takeSuppressions(l.scope(), state, now, closing))
	logInventorySuppressions(ctx, g.inventoryLimits.prune(now))
}

func (g *Gateway) admitInventory(ctx context.Context, l live, state *inventorySession) (bool, error) {
	scope := l.scope()
	now := time.Now()
	logInventorySuppressions(ctx, g.inventoryLimits.prune(now))
	allowed, dropped, capacity := g.inventoryLimits.admit(scope, state, now)
	if capacity {
		slog.WarnContext(ctx, "Kubernetes inventory agent tracking capacity reached",
			"organization_id", scope.Organization, "agent_limit", inventoryTrackedAgents)
	}
	logInventoryDrops(ctx, scope, dropped)
	if state.strikes >= inventoryStrikeLimit {
		return false, agentwire.Denied()
	}
	return allowed, nil
}

func (g *Gateway) flushInventoryDrops(ctx context.Context, l live, session *inventorySession) {
	if session.strikes == 0 {
		return
	}
	scope, now := l.scope(), time.Now()
	g.inventoryLimits.mu.Lock()
	dropped := session.fallback.flushDrops(now)
	if org := g.inventoryLimits.organizations[scope.Organization]; org != nil {
		if agent := org.agents[scope.Agent]; agent != nil {
			dropped += agent.flushDrops(now)
		}
	}
	g.inventoryLimits.mu.Unlock()
	logInventoryDrops(ctx, scope, dropped)
}

func logInventoryDrops(ctx context.Context, scope Scope, dropped int) {
	if dropped != 0 {
		slog.WarnContext(ctx, "Kubernetes inventory rate exceeded", "agent_id", scope.Agent, "dropped_reports", dropped)
	}
}
