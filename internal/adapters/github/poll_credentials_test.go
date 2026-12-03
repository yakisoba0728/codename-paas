package github

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestPollReusesReadOnlyInstallationAndRepositoryFor304(t *testing.T) {
	const etag = `"fixture"`
	const base = "https://api.github.com"
	var issued, repositories, heads int
	client := New(func(_ context.Context, _, method, target string, headers map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
		switch {
		case target == base+"/app/installations/2/access_tokens" && method == "POST":
			issued++
			return 201, nil, []byte(`{"token":"fixture","expires_at":"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `","permissions":{"contents":"read"}}`), nil
		case strings.HasPrefix(target, base+"/installation/repositories?") && method == "GET":
			repositories++
			return 200, nil, []byte(`{"total_count":1,"repositories":[{"id":3,"full_name":"example/repo","default_branch":"main"}]}`), nil
		case target == base+"/repos/example/repo/git/ref/heads/main" && method == "GET":
			heads++
			if condition := headers["If-None-Match"]; len(condition) == 1 && condition[0] == etag {
				return 304, nil, nil, nil
			}
			return 200, map[string][]string{"Etag": {etag}},
				[]byte(`{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + strings.Repeat("a", 40) + `"}}`), nil
		default:
			t.Errorf("unexpected provider call %s %s", method, target)
			return 404, nil, nil, nil
		}
	})
	jwt := secretvalue.New([]byte("fixture.jwt"))
	defer jwt.Destroy()
	source := Source{InstallationID: 2, RepositoryID: 3, Branch: "main"}
	first, err := client.Poll(t.Context(), source, jwt, "")
	if err != nil || first.ETag != etag {
		t.Fatalf("initial poll: %+v, %v", first, err)
	}
	next, err := client.Poll(t.Context(), source, jwt, first.ETag)
	if err != nil || !next.NotModified || next.ETag != etag || issued != 1 || repositories != 1 || heads != 2 {
		t.Fatalf("conditional poll: %+v, %v, token=%d repositories=%d head=%d", next, err, issued, repositories, heads)
	}
}
