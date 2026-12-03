package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRegistryCollectionWarnsOnlyForRejectedClientResponses(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusNotFound, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			const body = "private registry response"
			client, err := registry.New("https://registry.example.test", "fixture/gc",
				func(_ context.Context, _, method, _ string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
					if method != http.MethodDelete {
						t.Fatalf("삭제 요청의 메서드: %s", method)
					}
					return status, nil, []byte(body), nil
				})
			if err != nil {
				t.Fatal(err)
			}
			key := secretvalue.New([]byte("fixture:credential"))
			defer key.Destroy()
			var output bytes.Buffer
			sink := collectionDeleter{
				account:  RegistryGCAccount{Organization: work.ID{1}, Registry: work.ID{2}},
				registry: registry.Deleter{Client: client, Credential: key},
				logger:   slog.New(slog.NewJSONHandler(&output, nil)),
			}
			digest := work.Digest{3}
			err = sink.Delete(t.Context(), digest)
			success := status == http.StatusAccepted || status == http.StatusNotFound
			if (err == nil) != success || (!success && !errors.Is(err, registry.ErrManifest)) {
				t.Fatalf("HTTP %d에서 삭제 결과 불일치: %v", status, err)
			}
			warn := status == http.StatusForbidden || status == http.StatusTooManyRequests
			actual := output.String()
			if warn && (!strings.Contains(actual, "sha256:"+digest.String()) || !strings.Contains(actual, http.StatusText(status)) ||
				!strings.Contains(actual, `"level":"WARN"`)) {
				t.Fatalf("HTTP %d의 digest 또는 경고 누락: %s", status, actual)
			}
			if (!warn && actual != "") || strings.Contains(actual, body) || strings.Contains(actual, "fixture:credential") {
				t.Fatalf("HTTP %d 경고 범위가 잘못됨: %s", status, actual)
			}
		})
	}
}
