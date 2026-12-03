package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestLogPageLive(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	page := ports.LogPage{
		Organization:    scopeA.Ref().OrganizationID,
		Agent:           workID("00000000-0000-4000-8000-0000000000a6"),
		Epoch:           workID("00000000-0000-4000-8000-000000000721"),
		TrustGeneration: 1, Start: 0, End: 1,
		Entries: []ports.LogLine{{
			Application: workID("00000000-0000-4000-8000-0000000000a8"),
			Service:     workID("00000000-0000-4000-8000-0000000000c3"),
			ObservedAt:  time.Now(), SafeText: "fixture ready", Kind: "runtime",
		}},
	}
	requireOK(t, worker.CommitLogPage(ctx, page))
	requireOK(t, worker.CommitLogPage(ctx, page))
	gap := page
	gap.Entries, gap.GapReason, gap.Start, gap.End = nil, "spool-limit", 2, 4
	if err := worker.CommitLogPage(ctx, gap); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("out-of-order page was accepted: %v", err)
	}
	gap.Start = 1
	requireOK(t, worker.CommitLogPage(ctx, gap))
	requireOK(t, worker.CommitLogPage(ctx, gap))
	page.Start, page.End = 4, 5
	page.Entries[0].Application = ports.ID{9}
	if err := worker.CommitLogPage(ctx, page); err == nil {
		t.Fatal("page for a missing application was accepted")
	}
	page.Start, page.End = 0, 1
	page.TrustGeneration++
	if err := worker.CommitLogPage(ctx, page); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("wrong trust generation was accepted: %v", err)
	}
	requireOK(t, worker.inWorkerTx(ctx, page.Organization, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var next, lines, gaps int
		err := tx.QueryRow(ctx, `SELECT next_offset,
			(SELECT count(*) FROM logs WHERE org_id = $1 AND agent_id = $2 AND spool_epoch = $3),
			(SELECT count(*) FROM log_gaps WHERE org_id = $1 AND agent_id = $2 AND spool_epoch = $3)
			FROM log_spool_offsets WHERE org_id = $1 AND agent_id = $2 AND spool_epoch = $3`,
			postgresID(page.Organization), postgresID(page.Agent), postgresID(page.Epoch)).Scan(&next, &lines, &gaps)
		if err == nil && (next != 4 || lines != 1 || gaps != 1) {
			t.Fatalf("invalid committed replay state: cursor=%d records=%d gaps=%d", next, lines, gaps)
		}
		return err
	}))
}

func TestLogPageRejectsInvalidShape(t *testing.T) {
	store := &Store{}
	if err := store.CommitLogPage(context.Background(), ports.LogPage{}); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("invalid log page: %v", err)
	}
}
