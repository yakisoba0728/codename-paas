package supply

import (
	"context"
	"errors"
	"sync"
	"time"

	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type GitHubBranch struct {
	Organization ports.ID
	Hook         domain.GitHubHook
}

type PolledHead struct {
	Commit, ETag    string
	NotModified     bool
	LookupStartedAt time.Time
}

type BranchList func(context.Context) ([]GitHubBranch, error)

type PollHead func(context.Context, GitHubBranch, string) (PolledHead, error)

func NewGitHubPolls(list BranchList, poll PollHead, admit func(context.Context, ports.GitHubHeadObservation) error) (func(context.Context) error, error) {
	if list == nil || poll == nil || admit == nil {
		return nil, errcode.REQ006
	}
	var mu sync.Mutex
	current := make(map[GitHubBranch]PolledHead)
	return func(ctx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		branches, err := list(ctx)
		if err != nil {
			return err
		}
		next := make(map[GitHubBranch]PolledHead, len(branches))
		var failures error
		for _, branch := range branches {
			head, err := pollAndAdmit(ctx, branch, current[branch], poll, admit)
			failures = errors.Join(failures, err)
			next[branch] = head
		}
		current = next
		return failures
	}, nil
}

func pollAndAdmit(ctx context.Context, branch GitHubBranch, previous PolledHead, poll PollHead,
	admit func(context.Context, ports.GitHubHeadObservation) error) (PolledHead, error) {
	head, err := poll(ctx, branch, previous.ETag)
	if err != nil {
		return previous, err
	}
	started := head.LookupStartedAt
	if started.IsZero() {
		return previous, errcode.RUN002
	}
	if head.NotModified {
		head = previous
	}
	if head.Commit == "" {
		return previous, errcode.RUN002
	}
	// A 304 confirms the cached head at this lookup's start, so it also
	// advances the observation clock even though it creates no transition.
	err = admit(ctx, ports.GitHubHeadObservation{
		Organization: branch.Organization, LookupStartedAt: started,
		Revision: ports.SourceRevision{Source: branch.Hook.Source, Ref: branch.Hook.Ref, Commit: head.Commit},
	})
	if err != nil {
		return previous, err
	}
	return head, nil
}
