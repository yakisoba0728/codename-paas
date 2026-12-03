package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/codename-dev/codename/internal/domain/placement"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestReservationSnapshotChecksGroupGeneration(t *testing.T) {
	capacityErr := errors.New("capacity callback")
	store := ReservationStore{Capacity: func(context.Context, ports.TenantTx, work.ID) ([]placement.Candidate, error) {
		return nil, capacityErr
	}}
	for _, value := range []int64{math.MinInt64, -1, 0} {
		row := sqlgen.ReadReservationPlacementRow{GroupGeneration: value}
		_, _, err := store.reservationSnapshot(t.Context(), nil, pgtype.UUID{}, work.ID{}, row)
		if !errors.Is(err, errcode.RES001) {
			t.Fatalf("generation %d: error = %v, want %v", value, err, errcode.RES001)
		}
	}
	row := sqlgen.ReadReservationPlacementRow{GroupGeneration: math.MaxInt64}
	snapshot, _, err := store.reservationSnapshot(t.Context(), nil, pgtype.UUID{}, work.ID{}, row)
	if !errors.Is(err, capacityErr) || snapshot.Generation != math.MaxInt64 {
		t.Fatalf("valid maximum: generation = %d, error = %v", snapshot.Generation, err)
	}
}
