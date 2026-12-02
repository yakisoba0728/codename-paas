package providers

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

type uncertainWrite struct{ error }

func (uncertainWrite) OutcomeUnknown() bool { return true }

func TestPublishCompensation(t *testing.T) {
	failed := errors.New("failed step")
	cleanup := errors.New("failed cleanup")
	for _, test := range []struct {
		name                                        string
		configureErr, dnsErr, commitErr, dnsCleanup error
		newTunnel, newDNS                           bool
		want                                        []string
	}{
		{name: "success", newTunnel: true, newDNS: true},
		{name: "existing resources", commitErr: failed},
		{name: "existing DNS depends on new tunnel", commitErr: failed, newTunnel: true},
		{name: "uncertain commit", commitErr: uncertainWrite{failed}, newTunnel: true, newDNS: true},
		{name: "configuration failure", configureErr: failed, newTunnel: true, want: []string{"tunnel"}},
		{name: "definite DNS refusal", dnsErr: failed, newTunnel: true, want: []string{"tunnel"}},
		{name: "uncertain DNS", dnsErr: uncertainWrite{failed}, newTunnel: true},
		{name: "commit failure", commitErr: failed, newTunnel: true, newDNS: true, want: []string{"dns", "tunnel"}},
		{name: "cleanup failure", commitErr: failed, newTunnel: true, newDNS: true, dnsCleanup: cleanup, want: []string{"dns"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			makeStage := func(name string, created bool, stageErr, cleanupErr error) func(context.Context) (Undo, error) {
				return func(context.Context) (Undo, error) {
					if !created {
						return nil, stageErr
					}
					return func(ctx context.Context) error {
						if ctx.Err() != nil {
							t.Error("compensation received a canceled context")
						}
						calls = append(calls, name)
						return cleanupErr
					}, stageErr
				}
			}
			configure := makeStage("tunnel", test.newTunnel, test.configureErr, nil)
			bind := makeStage("dns", test.newDNS, test.dnsErr, test.dnsCleanup)
			err := Publish(ctx, configure, bind, func(context.Context) error { cancel(); return test.commitErr })
			if !slices.Equal(calls, test.want) || errors.Is(err, cleanup) != (test.dnsCleanup != nil) ||
				(err == nil) != (test.configureErr == nil && test.dnsErr == nil && test.commitErr == nil) {
				t.Fatalf("compensation %v, error %v", calls, err)
			}
		})
	}
}

func TestDNSOwnerMarker(t *testing.T) {
	marker, err := DNSOwnerMarker(ports.ID{1}, ports.ID{2})
	if err != nil || marker != "codename:01000000:02000000-0000-0000-0000-000000000000" {
		t.Fatalf("unexpected marker: %q %v", marker, err)
	}
	if _, err := DNSOwnerMarker(ports.ID{1}, ports.ID{}); err == nil {
		t.Fatal("empty route ID accepted")
	}
}

func TestHandoff(t *testing.T) {
	failure := errors.New("intake failed")
	for _, acceptErr := range []error{nil, failure, uncertainWrite{failure}} {
		calls := 0
		err := Handoff(t.Context(), func(context.Context) error { return acceptErr }, func(context.Context) error {
			calls++
			return nil
		})
		if !errors.Is(err, acceptErr) || (calls == 1) != (errors.Is(acceptErr, failure)) {
			t.Fatalf("handoff error %v and %d revocations", err, calls)
		}
	}
}
