package release

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

func TestReleaseViewUpdatedAt(t *testing.T) {
	created := time.Unix(100, 0).UTC()
	latest := created.Add(time.Minute)
	for _, tt := range []struct {
		name    string
		targets []ports.ReleaseTargetRecord
		want    time.Time
	}{
		{"no observations", nil, created},
		{"older observation", []ports.ReleaseTargetRecord{{ObservedAt: created.Add(-time.Second)}}, created},
		{"newer observations", []ports.ReleaseTargetRecord{
			{ObservedAt: latest},
			{ObservedAt: created.Add(time.Second)},
		}, latest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body, err := releaseView(ports.ReleaseQuery{}, ports.ReleaseRecord{CreatedAt: created, Targets: tt.targets})
			if err != nil {
				t.Fatal(err)
			}
			if got := body.Metadata.UpdatedAt; !got.Equal(tt.want) {
				t.Fatalf("updated at = %v, want %v", got, tt.want)
			}
		})
	}
}
