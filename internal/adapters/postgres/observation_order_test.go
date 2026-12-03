package postgres

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestGitHubLookupStartOrder(t *testing.T) {
	current := time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	previous := pgtype.Timestamptz{Time: current, Valid: true}
	for _, item := range []struct {
		started  time.Time
		obsolete bool
	}{
		{current.Add(-time.Microsecond), true},
		{current, true},
		{current.Add(time.Microsecond), false},
	} {
		if actual := obsoleteGitHubLookup(item.started, previous); actual != item.obsolete {
			t.Fatalf("조회 시작 시각 %s의 오래된 관측 판정 = %t, 기대 %t", item.started.Format(time.RFC3339Nano), actual, item.obsolete)
		}
	}
	if obsoleteGitHubLookup(current, pgtype.Timestamptz{}) {
		t.Fatal("관측 이력이 없는 첫 조회를 거부함")
	}
}
