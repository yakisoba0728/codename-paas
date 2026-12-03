package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const registryResponseFixture = "private registry response"

func TestRegistryCollectionWarnsOnlyForRejectedClientResponses(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusNotFound, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client, err := registry.New("https://registry.example.test", "fixture/gc",
				func(_ context.Context, _, method, _ string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
					if method != http.MethodDelete {
						t.Fatalf("삭제 요청의 메서드: %s", method)
					}
					return status, nil, []byte(registryResponseFixture), nil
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
			checkCollectionWarning(t, status, output.String(), digest)
		})
	}
}

func checkCollectionWarning(t *testing.T, status int, output string, digest work.Digest) {
	t.Helper()
	switch status {
	case http.StatusForbidden, http.StatusTooManyRequests:
		if !strings.Contains(output, "sha256:"+digest.String()) || !strings.Contains(output, fmt.Sprintf(`"http_status":%d`, status)) ||
			!strings.Contains(output, `"level":"WARN"`) {
			t.Fatalf("HTTP %d의 digest 또는 경고 누락: %s", status, output)
		}
	default:
		if output != "" {
			t.Fatalf("HTTP %d에서 예상하지 않은 경고: %s", status, output)
		}
	}
	if strings.Contains(output, registryResponseFixture) || strings.Contains(output, "fixture:credential") {
		t.Fatalf("HTTP %d 경고 범위가 잘못됨: %s", status, output)
	}
}
