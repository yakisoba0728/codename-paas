package bootstrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRenewalJitterRejectsNonpositiveLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{0, -time.Second} {
		t.Run(lifetime.String(), func(t *testing.T) {
			if jitter, err := renewalJitter(lifetime); jitter != 0 || !errors.Is(err, session.ErrAuthority) {
				t.Fatalf("renewal jitter for lifetime %s = %s, %v", lifetime, jitter, err)
			}
		})
	}
}

func TestRenewalKeepsPreviousStreamUntilSuccessorReady(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	previous, successor := tls.Certificate{Leaf: &x509.Certificate{}}, tls.Certificate{Leaf: &x509.Certificate{}}
	previousStopped := make(chan struct{})
	firstFailure := make(chan struct{})
	retryStarted := make(chan struct{})
	allowReady := make(chan struct{})
	activated := make(chan struct{})
	result := make(chan error, 1)
	var attempts atomic.Int32
	go func() {
		result <- runRenewingSession(ctx, previous, func(ctx context.Context, _ tls.Certificate, replacement bool,
			ready func(context.Context) error, next chan<- tls.Certificate) error {
			if !replacement {
				defer close(previousStopped)
				if err := ready(ctx); err != nil {
					return err
				}
				next <- successor
				<-ctx.Done()
				return ctx.Err()
			}
			if attempts.Add(1) == 1 {
				close(firstFailure)
				return errors.New("replacement handshake was unavailable")
			}
			close(retryStarted)
			select {
			case <-allowReady:
			case <-ctx.Done():
				return ctx.Err()
			}
			if err := ready(ctx); err != nil {
				return err
			}
			close(activated)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	awaitRenewalEvent(t, ctx, firstFailure)
	awaitRenewalEvent(t, ctx, retryStarted)
	if renewalEventClosed(previousStopped) {
		t.Fatal("an unsuccessful replacement stopped the previous stream")
	}
	close(allowReady)
	awaitRenewalEvent(t, ctx, activated)
	if !renewalEventClosed(previousStopped) {
		t.Fatal("the successor started reporting before the previous stream stopped")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected session return: %v", err)
	}
}

func TestClosedRenewalConnectionKeepsPreviousPullCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert := tls.Certificate{Leaf: &x509.Certificate{}}
		pulls := &imagePullRuntime{secrets: make(map[pullCredentialKey]*pullCredential)}
		defer pulls.clear()
		slot, version := pullCredentialKey{}, work.ID{1}
		if err := pulls.hold(slot, version, []byte("fixture-token")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		candidateReturned := make(chan error, 1)
		result := make(chan error, 1)
		go func() {
			result <- runRenewingSession(ctx, cert, func(ctx context.Context, _ tls.Certificate, replacement bool,
				ready func(context.Context) error, next chan<- tls.Certificate) error {
				ready, release := pulls.sessionScope(ready)
				defer release()
				if replacement {
					closed, closeStream := context.WithCancel(ctx)
					closeStream()
					err := ready(closed)
					candidateReturned <- err
					<-ctx.Done()
					return err
				}
				if err := ready(ctx); err != nil {
					return err
				}
				next <- cert
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		defer func() {
			cancel()
			if err := <-result; !errors.Is(err, context.Canceled) {
				t.Errorf("session shutdown returned %v", err)
			}
		}()

		synctest.Wait()
		select {
		case err := <-candidateReturned:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("closed candidate readiness returned %v", err)
			}
		default:
			t.Fatal("closed candidate did not return from readiness")
		}
		entry := pulls.take(slot, version)
		if entry == nil {
			t.Fatal("closed candidate removed the previous session's pull credential")
		}
		entry.value.Destroy()
	})
}

func awaitRenewalEvent(t *testing.T, ctx context.Context, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-ctx.Done():
		t.Fatal("certificate handoff did not reach the expected transition")
	}
}

func renewalEventClosed(event <-chan struct{}) bool {
	select {
	case <-event:
		return true
	default:
		return false
	}
}
