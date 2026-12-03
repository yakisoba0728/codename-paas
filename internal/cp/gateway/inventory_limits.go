package gateway

import (
	"context"
	"log/slog"
	"sync"
	"time"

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
	bucket  inventoryBucket
	strikes int
}

type inventoryAgent struct {
	bucket               inventoryBucket
	auditAfter, loggedAt time.Time
	dropped              int
}

type inventoryKey struct{ org, agent string }

type inventoryLimits struct {
	mu       sync.Mutex
	agents   map[inventoryKey]*inventoryAgent
	pruneAt  time.Time
	overflow inventoryAgent
}

func (l *inventoryLimits) agent(scope Scope, now time.Time) *inventoryAgent {
	if !now.Before(l.pruneAt) {
		for key, agent := range l.agents {
			if !now.Before(agent.auditAfter) && !now.Before(agent.bucket.next.Add(inventoryDropWindow)) &&
				!now.Before(agent.loggedAt.Add(inventoryDropWindow)) {
				delete(l.agents, key)
			}
		}
		l.pruneAt = now.Add(inventoryDropWindow)
	}
	key := inventoryKey{scope.Organization, scope.Agent}
	agent := l.agents[key]
	if agent == nil && len(l.agents) < inventoryTrackedAgents {
		if l.agents == nil {
			l.agents = make(map[inventoryKey]*inventoryAgent)
		}
		agent = new(inventoryAgent)
		l.agents[key] = agent
	}
	return agent
}

func (l *inventoryLimits) admit(scope Scope, session *inventorySession, now time.Time) (allowed bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	agent := l.agent(scope, now)
	if agent != nil && session.bucket.allow(now) && agent.bucket.allow(now) {
		session.strikes = 0
		return true, agent.flushDrops(now)
	}
	session.strikes++
	if agent == nil {
		agent = &l.overflow
	}
	agent.dropped++
	if session.strikes == inventoryStrikeLimit || !agent.loggedAt.IsZero() {
		return false, agent.flushDrops(now)
	}
	return false, 0
}

func (a *inventoryAgent) flushDrops(now time.Time) int {
	if a.dropped == 0 || now.Before(a.loggedAt.Add(inventoryDropWindow)) {
		return 0
	}
	dropped := a.dropped
	a.loggedAt, a.dropped = now, 0
	return dropped
}

func (l *inventoryLimits) audit(scope Scope, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	agent := l.agent(scope, now)
	if agent == nil || now.Before(agent.auditAfter) {
		return false
	}
	agent.auditAfter = now.Add(inventoryAuditWindow)
	return true
}

func (g *Gateway) admitInventory(ctx context.Context, l live, state *inventorySession) (bool, error) {
	scope := l.scope()
	allowed, dropped := g.inventoryLimits.admit(scope, state, time.Now())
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
	scope := l.scope()
	g.inventoryLimits.mu.Lock()
	agent := g.inventoryLimits.agents[inventoryKey{scope.Organization, scope.Agent}]
	if agent == nil {
		agent = &g.inventoryLimits.overflow
	}
	dropped := agent.flushDrops(time.Now())
	g.inventoryLimits.mu.Unlock()
	logInventoryDrops(ctx, scope, dropped)
}

func logInventoryDrops(ctx context.Context, scope Scope, dropped int) {
	if dropped != 0 {
		slog.WarnContext(ctx, "Kubernetes inventory rate exceeded", "agent_id", scope.Agent, "dropped_reports", dropped)
	}
}
