package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestAwaitTransitionObservationRetriesOnlyThePendingReview(t *testing.T) {
	for _, test := range []struct {
		name    string
		results []error
		want    error
		calls   int
	}{
		{name: "stored while waiting", results: []error{ports.ErrTransitionObservationPending, ports.ErrTransitionObservationPending, nil}, calls: 3},
		{name: "other failure answers at once", results: []error{errcode.RUN002}, want: errcode.RUN002, calls: 1},
		{name: "evidence changed while waiting", results: []error{ports.ErrTransitionObservationPending, errcode.PLAN003}, want: errcode.PLAN003, calls: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			err := awaitTransitionObservation(t.Context(), 5*time.Second, func(context.Context) error {
				calls++
				return test.results[calls-1]
			})
			if !errors.Is(err, test.want) || (test.want == nil && err != nil) || calls != test.calls {
				t.Fatalf("got %v after %d reviews, want %v after %d", err, calls, test.want, test.calls)
			}
		})
	}
	t.Run("never stored", func(t *testing.T) {
		calls, started := 0, time.Now()
		err := awaitTransitionObservation(t.Context(), time.Second, func(context.Context) error {
			calls++
			return ports.ErrTransitionObservationPending
		})
		if !errors.Is(err, ports.ErrTransitionObservationPending) || calls < 2 || time.Since(started) > 2*time.Second {
			t.Fatalf("got %v after %d reviews in %s", err, calls, time.Since(started))
		}
	})
}

func TestAdoptionPlanAwaitsTheReviewOfItsInput(t *testing.T) {
	var got []ports.TransitionAdoptionRequest
	registry := releasePlanRegistry{await: func(_ context.Context, request ports.TransitionAdoptionRequest) error {
		got = append(got, request)
		return nil
	}}
	scope := model.ScopeRef{OrganizationID: work.ID{1}}
	input, err := json.Marshal(map[string]any{"baseGeneration": 1, "resourceRef": work.ID{2}, "targetRef": work.ID{3}, "reason": "r"})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.AwaitTransitionReview(t.Context(), scope, work.ID{4}, input); err != nil {
		t.Fatal(err)
	}
	want := ports.TransitionAdoptionRequest{Scope: scope, Operation: work.ID{4}, Resource: work.ID{2}, Target: work.ID{3}}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("awaited %+v, want %+v", got, want)
	}
	if err := registry.AwaitTransitionReview(t.Context(), scope, work.ID{4}, json.RawMessage(`{}`)); err != nil || len(got) != 1 {
		t.Fatalf("an input without references waited: %v, %d", err, len(got))
	}
}

func TestAwaitedTransitionConfirmKeepsItsAnswers(t *testing.T) {
	for _, test := range []struct {
		name string
		last error
		want error
	}{
		{name: "confirmed", last: nil, want: nil},
		{name: "observation never stored", last: ports.ErrTransitionObservationPending, want: errcode.RUN002},
		{name: "evidence changed", last: errors.New("denied"), want: errcode.PLAN003},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			confirm := awaitedTransitionConfirm(func(context.Context, ports.TransitionAdoptionConfirmation) error {
				calls++
				if calls == 1 {
					return ports.ErrTransitionObservationPending
				}
				return test.last
			})
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := confirm(ctx, ports.TransitionAdoptionConfirmation{})
			if !errors.Is(err, test.want) || (test.want == nil && err != nil) || calls < 2 {
				t.Fatalf("got %v after %d confirmations, want %v", err, calls, test.want)
			}
		})
	}
}
