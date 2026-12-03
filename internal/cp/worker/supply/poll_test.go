package supply

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestLookupRejectsUnsolicitedAndMismatched304(t *testing.T) {
	for _, etag := range []string{"", `"accepted"`} {
		lookup := GitHubLookup{Poll: func(context.Context, GitHubBranch, string) (PolledHead, error) {
			return PolledHead{NotModified: true, ETag: `"other"`}, nil
		}}
		head, err := lookup.read(t.Context(), GitHubBranch{}, ports.GitHubLookupFence{ETag: etag, ExpiresAt: time.Now().Add(time.Minute)})
		if !errors.Is(err, errcode.RUN002) || head != (PolledHead{}) {
			t.Fatalf("lookup with ETag %q accepted unrelated 304: %+v, %v", etag, head, err)
		}
	}
}

type lookupIntake struct {
	begin    func(context.Context, ports.GitHubLookupKey) (ports.GitHubLookupFence, error)
	complete func(context.Context, ports.GitHubHeadObservation) (ports.GitHubLookupResult, error)
}

func (s lookupIntake) Begin(ctx context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
	return s.begin(ctx, key)
}

func (s lookupIntake) Complete(ctx context.Context, value ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
	return s.complete(ctx, value)
}

func TestGitHubPollReadsETagFromAdmittedFence(t *testing.T) {
	branch := GitHubBranch{Organization: ports.ID{1}, Hook: domain.GitHubHook{
		Source: ports.SourceConnectionRef{2}, Ref: "refs/heads/main", InstallationID: 3, RepositoryID: 4,
	}}
	sha := strings.Repeat("a", 40)
	const etag = `"head-a"`
	var issued work.Generation
	var accepted []ports.GitHubHeadObservation
	intake := lookupIntake{
		begin: func(_ context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
			if key.Organization != branch.Organization || key.Source != branch.Hook.Source || key.Ref != branch.Hook.Ref {
				t.Fatalf("lookup key changed: %+v", key)
			}
			issued++
			return ports.GitHubLookupFence{Number: issued, ExpiresAt: time.Now().Add(30 * time.Second), ETag: []string{"", etag}[issued-1]}, nil
		},
		complete: func(_ context.Context, value ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
			accepted = append(accepted, value)
			return ports.GitHubLookupResult{Accepted: true}, nil
		},
	}
	lookup := GitHubLookup{Intake: intake, Poll: func(ctx context.Context, got GitHubBranch, condition string) (PolledHead, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > githubLookupTimeout || got != branch {
			t.Fatalf("lookup did not use the approved branch or provider timeout: %+v, %v", got, deadline)
		}
		if issued == 1 && condition == "" {
			return PolledHead{Commit: sha, ETag: etag}, nil
		}
		if issued != 2 || condition != etag {
			t.Fatalf("conditional lookup used wrong fence or ETag: %d, %q", issued, condition)
		}
		return PolledHead{NotModified: true, ETag: etag}, nil
	}}
	for range 2 {
		// Recreate the poll work to ensure its ETag has no process-local dependency.
		poll, err := NewGitHubPolls(func(context.Context) ([]GitHubBranch, error) { return []GitHubBranch{branch}, nil }, lookup)
		if err != nil {
			t.Fatal(err)
		}
		if err := poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(accepted) != 2 || accepted[0].Fence != 1 || accepted[0].Revision.Commit != sha ||
		accepted[1].Fence != 2 || !accepted[1].NotModified || accepted[1].Revision.Commit != "" || accepted[1].ETag != etag {
		t.Fatalf("200/304 intake = %+v", accepted)
	}
}

func TestGitHubLookupRunsOneCoalescedRecheck(t *testing.T) {
	branch := GitHubBranch{Organization: ports.ID{1}, Hook: domain.GitHubHook{Source: ports.SourceConnectionRef{2}, Ref: "refs/heads/main"}}
	delivery := ports.ID{3}
	var reads, finishes int
	lookup := GitHubLookup{
		Intake: lookupIntake{
			begin: func(context.Context, ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
				return ports.GitHubLookupFence{Number: 4, ExpiresAt: time.Now().Add(30 * time.Second)}, nil
			},
			complete: func(_ context.Context, head ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
				finishes++
				if finishes == 1 && head.Fence == 4 && head.Delivery == delivery {
					return ports.GitHubLookupResult{Accepted: true, Next: ports.GitHubLookupFence{
						Number: 5, ETag: head.ETag, ExpiresAt: time.Now().Add(30 * time.Second),
					}}, nil
				}
				if finishes != 2 || head.Fence != 5 || head.Delivery != (ports.ID{}) || !head.NotModified {
					t.Fatalf("wrong follow-up observation: %+v", head)
				}
				return ports.GitHubLookupResult{Accepted: true}, nil
			},
		},
		Poll: func(_ context.Context, _ GitHubBranch, condition string) (PolledHead, error) {
			reads++
			if reads == 1 && condition == "" {
				return PolledHead{Commit: strings.Repeat("a", 40), ETag: `"A"`}, nil
			}
			if reads != 2 || condition != `"A"` {
				t.Fatalf("recheck used unexpected ETag %q", condition)
			}
			return PolledHead{ETag: condition, NotModified: true}, nil
		},
	}
	if err := lookup.Observe(t.Context(), branch, delivery); err != nil || reads != 2 || finishes != 2 {
		t.Fatalf("coalesced recheck did not run once: reads=%d, completions=%d, err=%v", reads, finishes, err)
	}
}
