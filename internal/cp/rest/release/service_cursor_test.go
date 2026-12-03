package release

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestCursorTimestampBounds(t *testing.T) {
	service := Service{cursorKey: work.Digest{1}}
	id := work.ID{1}
	const action = "listRelease"
	maximum := time.UnixMicro(math.MaxInt64).UTC()

	cases := []struct {
		name   string
		asOf   uint64
		before uint64
		valid  bool
	}{
		{"maximum", math.MaxInt64, math.MaxInt64, true},
		{"as-of overflow", math.MaxInt64 + 1, math.MaxInt64, false},
		{"before overflow", math.MaxInt64, math.MaxInt64 + 1, false},
		{"negative as-of", math.MaxUint64, math.MaxInt64, false},
		{"negative before", math.MaxInt64, math.MaxUint64, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			query := ports.ReleaseQuery{AsOf: maximum}
			payload := binary.BigEndian.AppendUint64(nil, tt.asOf)
			payload = binary.BigEndian.AppendUint64(payload, tt.before)
			payload = append(payload, id[:]...)
			data := append(payload, service.cursorMAC(action, query, payload)...)
			err := service.decodeCursor(action, &query, base64.RawURLEncoding.EncodeToString(data))
			if !tt.valid {
				if !errors.Is(err, errcode.REQ001) {
					t.Fatalf("decodeCursor error = %v, want %v", err, errcode.REQ001)
				}
				if !query.AsOf.Equal(maximum) || !query.BeforeTime.IsZero() || query.Before != (work.ID{}) {
					t.Fatalf("invalid cursor changed the query: %+v", query)
				}
				return
			}
			if err != nil || !query.AsOf.Equal(maximum) || !query.BeforeTime.Equal(maximum) || query.Before != id {
				t.Fatalf("valid cursor decoded as %+v, error = %v", query, err)
			}
		})
	}
}

func TestCursorTimestampRoundTrip(t *testing.T) {
	service := Service{cursorKey: work.Digest{1}}
	query := ports.ReleaseQuery{AsOf: time.Unix(1700000000, 123000).UTC()}
	before := query.AsOf.Add(-time.Second)
	id := work.ID{1}
	const action = "listRevision"
	token := service.encodeCursor(action, query, id, before)
	if err := service.decodeCursor(action, &query, *token); err != nil {
		t.Fatal(err)
	}
	if !query.BeforeTime.Equal(before) || query.Before != id {
		t.Fatalf("decoded cursor before = %v, %v", query.BeforeTime, query.Before)
	}
}
