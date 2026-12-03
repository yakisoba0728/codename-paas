package rest

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type webhookBucket struct {
	at     time.Time
	tokens float64
}

func (b *webhookBucket) allow(now time.Time, burst, perSecond float64) bool {
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*perSecond)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type webhookLimiter struct {
	mu     sync.Mutex
	global webhookBucket
	hooks  map[work.ID]webhookBucket
	peers  map[netip.Addr]webhookBucket
	sweep  time.Time
	active chan struct{}
}

func newWebhookLimiter() *webhookLimiter {
	return &webhookLimiter{hooks: make(map[work.ID]webhookBucket),
		peers: make(map[netip.Addr]webhookBucket), active: make(chan struct{}, 4)}
}

func (l *webhookLimiter) serve(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case l.active <- struct{}{}:
			defer func() { <-l.active }()
		default:
			writeProblem(w, r, errcode.AUTH004)
			return
		}
		hook, err := work.ParseID(chi.URLParam(r, "hookId"))
		if err != nil {
			writeProblem(w, r, errcode.RES001)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		peer, _ := netip.ParseAddr(host)
		if !l.allow(time.Now(), hook, peer.Unmap()) {
			writeProblem(w, r, errcode.AUTH004)
			return
		}
		next(w, r)
	}
}

func (l *webhookLimiter) allow(now time.Time, hook work.ID, peer netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.global.allow(now, 32, 10) {
		return false
	}
	if now.Sub(l.sweep) >= time.Minute {
		expireWebhookBuckets(l.peers, now)
		expireWebhookBuckets(l.hooks, now)
		l.sweep = now
	}
	return takeWebhookToken(l.peers, peer, now) && takeWebhookToken(l.hooks, hook, now)
}

func expireWebhookBuckets[K comparable](buckets map[K]webhookBucket, now time.Time) {
	for id, bucket := range buckets {
		if now.Sub(bucket.at) >= time.Minute {
			delete(buckets, id)
		}
	}
}

func takeWebhookToken[K comparable](buckets map[K]webhookBucket, key K, now time.Time) bool {
	bucket, exists := buckets[key]
	if !exists && len(buckets) >= 2048 {
		return false
	}
	allow := bucket.allow(now, 16, 1)
	buckets[key] = bucket
	return allow
}
