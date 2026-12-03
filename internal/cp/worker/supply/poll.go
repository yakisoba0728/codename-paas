package supply

import (
	"context"
	"errors"
	"time"

	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const githubLookupTimeout = 20 * time.Second

type GitHubBranch struct {
	Organization ports.ID
	Hook         domain.GitHubHook
}

type PolledHead struct {
	Commit, ETag string
	NotModified  bool
}

type BranchList func(context.Context) ([]GitHubBranch, error)
type PollHead func(context.Context, GitHubBranch, string) (PolledHead, error)

type GitHubLookupIntake interface {
	Begin(context.Context, ports.GitHubLookupKey) (ports.GitHubLookupFence, error)
	Complete(context.Context, ports.GitHubHeadObservation) (ports.GitHubLookupResult, error)
}

type GitHubLookup struct {
	Intake GitHubLookupIntake
	Poll   PollHead
}

func NewGitHubPolls(list BranchList, lookup GitHubLookup) (func(context.Context) error, error) {
	if list == nil || lookup.Poll == nil || lookup.Intake == nil {
		return nil, errcode.REQ006
	}
	return func(ctx context.Context) error {
		branches, err := list(ctx)
		if err != nil {
			return err
		}
		var failures error
		for _, branch := range branches {
			failures = errors.Join(failures, lookup.Observe(ctx, branch, ports.ID{}))
		}
		return failures
	}, nil
}

func (lookup GitHubLookup) Observe(ctx context.Context, branch GitHubBranch, delivery ports.ID) error {
	if lookup.Intake == nil || lookup.Poll == nil {
		return errcode.REQ006
	}
	fence, err := lookup.Intake.Begin(ctx, ports.GitHubLookupKey{
		Organization: branch.Organization, Source: branch.Hook.Source, Ref: branch.Hook.Ref,
	})
	if err != nil {
		return err
	}
	var failures error
	for fence.Number != 0 {
		head, err := lookup.read(ctx, branch, fence)
		result, completeErr := lookup.Intake.Complete(ctx, ports.GitHubHeadObservation{
			Organization: branch.Organization, Delivery: delivery, Fence: fence.Number, Failed: err != nil,
			Revision: ports.SourceRevision{Source: branch.Hook.Source, Ref: branch.Hook.Ref, Commit: head.Commit},
			ETag:     head.ETag, NotModified: head.NotModified,
		})
		failures = errors.Join(failures, err, completeErr)
		if completeErr != nil || !result.Accepted {
			return failures
		}
		if result.Next.Number != 0 && result.Next.Number <= fence.Number {
			return errors.Join(failures, errcode.WORK001)
		}
		fence, delivery = result.Next, ports.ID{}
	}
	return failures
}

func (lookup GitHubLookup) read(ctx context.Context, branch GitHubBranch, fence ports.GitHubLookupFence) (PolledHead, error) {
	deadline := time.Now().Add(githubLookupTimeout)
	if fence.ExpiresAt.Before(deadline) {
		deadline = fence.ExpiresAt
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := call.Err(); err != nil {
		return PolledHead{}, err
	}
	head, err := lookup.Poll(call, branch, fence.ETag)
	if err != nil {
		return PolledHead{}, err
	}
	if head.NotModified {
		if fence.ETag == "" || head.ETag != fence.ETag || head.Commit != "" {
			return PolledHead{}, errcode.RUN002
		}
	} else if head.Commit == "" {
		return PolledHead{}, errcode.RUN002
	}
	return head, nil
}
