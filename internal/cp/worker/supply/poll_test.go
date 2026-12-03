package supply

import (
	"context"
	"strings"
	"testing"
	"time"

	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/ports"
)

func TestGitHubPollSubmitsCachedHeadOn304(t *testing.T) {
	branch := GitHubBranch{Organization: ports.ID{1}, Hook: domain.GitHubHook{
		Source: ports.SourceConnectionRef{2}, Ref: "refs/heads/main", InstallationID: 3, RepositoryID: 4,
	}}
	sha := strings.Repeat("a", 40)
	const etag = `"head-a"`
	var beforeRequest time.Time
	var observations []ports.GitHubHeadObservation
	next, err := NewGitHubPolls(func(context.Context) ([]GitHubBranch, error) {
		return []GitHubBranch{branch}, nil
	}, func(_ context.Context, got GitHubBranch, condition string) (PolledHead, error) {
		beforeRequest = time.Now().UTC()
		if branch != got {
			t.Fatalf("조건부 조회의 등록 출처가 바뀜: %+v", got)
		}
		if len(observations) == 0 && condition == "" {
			return PolledHead{Commit: sha, ETag: etag, LookupStartedAt: beforeRequest}, nil
		}
		if condition != etag {
			t.Fatalf("조건부 조회의 ETag = %q, 기대 %q", condition, etag)
		}
		return PolledHead{NotModified: true, ETag: etag, LookupStartedAt: beforeRequest}, nil
	}, func(_ context.Context, value ports.GitHubHeadObservation) error {
		if !value.LookupStartedAt.Equal(beforeRequest) {
			t.Fatalf("요청 시작 전 시각으로 관측을 기록해야 함: %v", value.LookupStartedAt)
		}
		observations = append(observations, value)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := next(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(observations) != 2 || !observations[1].LookupStartedAt.After(observations[0].LookupStartedAt) {
		t.Fatalf("304가 같은 head를 새 시각으로 확인하지 않음: %+v", observations)
	}
	for _, value := range observations {
		if value.Revision.Commit != sha || value.Revision.Source != branch.Hook.Source ||
			value.Revision.Ref != branch.Hook.Ref || value.Organization != branch.Organization || value.Delivery != (ports.ID{}) {
			t.Fatalf("공통 접수에 전달된 출처가 바뀜: %+v", value)
		}
	}
}
