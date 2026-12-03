package edge_test

import (
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// CT-HC-01
func TestR3VWeakHealth404(t *testing.T) {
	l := openLab(t)
	healthy := os.Getenv("CN_R3C_EDGE_NEW")
	notfound := os.Getenv("CN_R3C_EDGE_NOTFOUND")
	cases := []struct {
		host     runtime.ApprovedHostname
		backend  string
		status   int
		explicit bool
	}{
		{"weak404.r3c.test", notfound, 404, false},
		{"weak401.r3c.test", os.Getenv("CN_R3C_EDGE_UNAUTHORIZED"), 401, false},
		{"weak302.r3c.test", os.Getenv("CN_R3C_EDGE_REDIRECT"), 302, false},
		{"explicit404.r3c.test", notfound, 200, true},
	}
	for i, tt := range cases {
		t.Run(string(tt.host), func(t *testing.T) {
			in := runtime.RouteIntent{
				Resource: work.ResourceRef{ID: work.ID{0x77, byte(i)}, Generation: 1, Fence: 1},
				Hostname: tt.host,
				Backends: []runtime.ApprovedEndpoint{{Host: tt.backend, Port: 8080}},
			}
			if tt.explicit {
				in.Backends[0].Health = runtime.BackendHealth{Path: "/"}
				in.Backends = append(in.Backends, runtime.ApprovedEndpoint{Host: healthy, Port: 8080})
			}
			prepared, err := l.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, in)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.renderer.Apply(t.Context(), l.envelope(in), prepared); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(7 * time.Second)
			for time.Now().Before(deadline) {
				reply, err := l.request(t.Context(), tt.host)
				if err != nil || reply.StatusCode != tt.status || reply.Revision == "" {
					t.Fatalf("응답=%+v, 오류=%v, 기대 HTTP=%d", reply, err, tt.status)
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}
