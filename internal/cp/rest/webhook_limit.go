package rest

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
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

const (
	// Admitted requests may still be sending their bodies; only read bodies take a processing slot,
	// so senders that stall cannot keep deliveries from being processed.
	webhookAdmissions      = 32
	webhookConcurrency     = 4
	webhookPeerConcurrency = 2
	webhookBodyTimeout     = 5 * time.Second
)

type webhookLimiter struct {
	mu         sync.Mutex
	global     webhookBucket
	hooks      map[work.ID]webhookBucket
	peers      map[netip.Addr]webhookBucket
	sweep      time.Time
	admitted   int
	processing int
	peerActive map[netip.Addr]int
}

func newWebhookLimiter() *webhookLimiter {
	return &webhookLimiter{hooks: make(map[work.ID]webhookBucket),
		peers: make(map[netip.Addr]webhookBucket), peerActive: make(map[netip.Addr]int)}
}

func (l *webhookLimiter) serve(next http.HandlerFunc) http.HandlerFunc {
	return l.serveAt(next, time.Now)
}

func (l *webhookLimiter) serveAt(next http.HandlerFunc, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hook, err := work.ParseID(chi.URLParam(r, "hookId"))
		if err != nil {
			writeProblem(w, r, errcode.RES001)
			return
		}
		peer := webhookPeer(r.RemoteAddr)
		if !l.enter(now(), hook, peer) {
			writeProblem(w, r, errcode.AUTH004)
			return
		}
		defer l.leave(peer)
		next(w, r)
	}
}

// webhookPeer is what one sender controls: an IPv4 address or an IPv6 /64.
func webhookPeer(remote string) netip.Addr {
	host, _, _ := net.SplitHostPort(remote)
	peer, _ := netip.ParseAddr(host)
	peer = peer.Unmap()
	if peer.Is6() {
		network, _ := peer.Prefix(64)
		return network.Addr()
	}
	return peer
}

// process runs receive in a processing slot, or refuses the delivery when none is free.
func (l *webhookLimiter) process(receive ReceiveWebhook) ReceiveWebhook {
	return func(ctx context.Context, delivery ports.GitHubDelivery) (bool, error) {
		if !l.claim() {
			return false, errcode.AUTH004
		}
		defer l.release()
		return receive(ctx, delivery)
	}
}

func (l *webhookLimiter) claim() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.processing >= webhookConcurrency {
		return false
	}
	l.processing++
	return true
}

func (l *webhookLimiter) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.processing--
}

func (l *webhookLimiter) enter(now time.Time, hook work.ID, peer netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.sweep) >= time.Minute {
		expireWebhookBuckets(l.peers, now)
		expireWebhookBuckets(l.hooks, now)
		l.sweep = now
	}
	peerBucket, peerOK := webhookToken(l.peers, peer, now)
	hookBucket, hookOK := webhookToken(l.hooks, hook, now)
	if !peerOK || !hookOK || l.peerActive[peer] >= webhookPeerConcurrency ||
		l.admitted >= webhookAdmissions || l.processing >= webhookConcurrency {
		return false
	}
	if !l.global.allow(now, 32, 10) {
		return false
	}
	l.peers[peer], l.hooks[hook] = peerBucket, hookBucket
	l.admitted++
	l.peerActive[peer]++
	return true
}

func (l *webhookLimiter) leave(peer netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.admitted--
	l.peerActive[peer]--
	if l.peerActive[peer] == 0 {
		delete(l.peerActive, peer)
	}
}

func expireWebhookBuckets[K comparable](buckets map[K]webhookBucket, now time.Time) {
	for id, bucket := range buckets {
		if now.Sub(bucket.at) >= time.Minute {
			delete(buckets, id)
		}
	}
}

func webhookToken[K comparable](buckets map[K]webhookBucket, key K, now time.Time) (webhookBucket, bool) {
	bucket, exists := buckets[key]
	if !exists && len(buckets) >= 2048 {
		return webhookBucket{}, false
	}
	allowed := bucket.allow(now, 16, 1)
	return bucket, allowed
}
