package paging

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestLimit(t *testing.T) {
	for _, tt := range []struct {
		name string
		size *int
		want int32
		err  error
	}{
		{"default", nil, 50, nil},
		{"minimum", new(1), 1, nil},
		{"maximum", new(100), 100, nil},
		{"zero", new(0), 0, errcode.REQ001},
		{"above maximum", new(101), 0, errcode.REQ001},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Limit(tt.size)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("limit = (%d, %v), want (%d, %v)", got, err, tt.want, tt.err)
			}
		})
	}
}
