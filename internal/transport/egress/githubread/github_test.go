package githubread

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestRepositoryRequiresExactlyTheApprovedRepository(t *testing.T) {
	token := secretvalue.New([]byte("fixture-token"))
	t.Cleanup(token.Destroy)
	const endpoint = APIOrigin + "/installation/repositories"
	for _, check := range []struct {
		name string
		body string
		want error
	}{
		{"approved", `{"total_count":1,"repositories":[{"id":23,"full_name":"owner/team","default_branch":"main"}]}`, nil},
		{"several repositories", `{"total_count":2,"repositories":[{"id":23,"full_name":"owner/team","default_branch":"main"}]}`, ErrResponse},
		{"different repository", `{"total_count":1,"repositories":[{"id":24,"full_name":"owner/team","default_branch":"main"}]}`, ErrResponse},
		{"malformed response", `{"total_count":`, ErrResponse},
	} {
		t.Run(check.name, func(t *testing.T) {
			var requests int
			reader := New(func(_ context.Context, scope, method, address string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
				requests++
				if method != http.MethodGet || scope != endpoint || address != endpoint+"?per_page=2" {
					t.Errorf("repository request method=%q scope=%q address=%q", method, scope, address)
				}
				return http.StatusOK, nil, []byte(check.body), nil
			})
			repository, err := reader.Repository(t.Context(), 23, token)
			want := Repository{ID: 23, FullName: "owner/team", DefaultBranch: "main"}
			if check.want != nil {
				want = Repository{}
			}
			if !errors.Is(err, check.want) || repository != want || requests != 1 {
				t.Fatalf("repository=%+v requests=%d error=%v", repository, requests, err)
			}
		})
	}
}

func TestRevokeRequiresShortLivedTokenAndProviderConfirmation(t *testing.T) {
	const endpoint = APIOrigin + "/installation/token"
	token := secretvalue.New([]byte("fixture-token"))
	t.Cleanup(token.Destroy)
	for _, status := range []int{http.StatusNoContent, http.StatusServiceUnavailable} {
		var requests int
		var sentHeaders map[string][]string
		reader := New(func(_ context.Context, scope, method, address string, header map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
			requests++
			sentHeaders = header
			if method != http.MethodDelete || scope != endpoint || address != endpoint || len(header["Authorization"]) != 1 {
				t.Error("revocation request did not stay within the installation token endpoint")
			}
			return status, nil, nil, nil
		})
		if err := reader.Revoke(t.Context(), secretvalue.Value{}); !errors.Is(err, ErrInput) || requests != 0 {
			t.Fatalf("missing token error=%v requests=%d", err, requests)
		}
		var want error
		if status != http.StatusNoContent {
			want = ErrResponse
		}
		if err := reader.Revoke(t.Context(), token); !errors.Is(err, want) || requests != 1 || len(sentHeaders["Authorization"]) != 0 {
			t.Fatalf("revocation status=%d requests=%d error=%v", status, requests, err)
		}
	}
}

func TestCheckoutStagesOnlyVerifiedBlobsAndKeepsExistingFiles(t *testing.T) {
	const origin = APIOrigin + "/repos/owner/team"
	const contents = "verified contents\n"
	entry := treeEntry{Path: "selected/run", Mode: "100755", Type: "blob", SHA: gitBlobID([]byte(contents)), Size: int64(len(contents))}
	var requests int
	reader := New(func(_ context.Context, scope, method, address string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
		requests++
		want := origin + "/git/blobs/" + entry.SHA
		if scope != want || address != want || method != http.MethodGet {
			t.Errorf("blob request method=%q scope=%q target=%q", method, scope, address)
		}
		payload := fmt.Sprintf(`{"sha":%q,"encoding":"base64","size":%d,"content":%q}`,
			entry.SHA, entry.Size, base64.StdEncoding.EncodeToString([]byte(contents)))
		return http.StatusOK, nil, []byte(payload), nil
	})
	token := secretvalue.New([]byte("fixture-token"))
	t.Cleanup(token.Destroy)
	root := t.TempDir()
	entries := []treeEntry{{Path: "unselected/run", Type: "blob"}, entry}
	if err := reader.stageTree(t.Context(), origin, token, entries, "selected", root); err != nil || requests != 1 {
		t.Fatalf("stage requests=%d error=%v", requests, err)
	}
	staged, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staged.Close() })
	info, err := staged.Stat("run")
	if err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("executable blob metadata=%v error=%v", info, err)
	}
	if err := reader.stageTree(t.Context(), origin, token, entries, "selected", root); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing staged file was overwritten: %v", err)
	}
	if body, err := staged.ReadFile("run"); err != nil || string(body) != contents || requests != 2 {
		t.Fatalf("staged content changed: requests=%d error=%v", requests, err)
	}
}

func TestReadTreeRejectsAnIncompleteRepositorySnapshot(t *testing.T) {
	const endpoint = APIOrigin + "/repos/owner/team"
	const commit = "d2be8efc8fdb3356cf039e51af17a8ec6c654aaf"
	const tree = "e1eaf08422222222222222222222222222222222"
	steps := []struct{ address, body string }{
		{endpoint + "/git/commits/" + commit, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, commit, tree)},
		{endpoint + "/git/trees/" + tree + "?recursive=1", fmt.Sprintf(`{"sha":%q,"truncated":true,"tree":[]}`, tree)},
	}
	requests := 0
	reader := New(func(_ context.Context, _, method, address string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
		if requests >= len(steps) || method != http.MethodGet || address != steps[requests].address {
			t.Fatalf("unexpected snapshot request %q %q", method, address)
		}
		body := steps[requests].body
		requests++
		return http.StatusOK, nil, []byte(body), nil
	})
	token := secretvalue.New([]byte("fixture-token"))
	t.Cleanup(token.Destroy)
	if entries, err := reader.readTree(t.Context(), endpoint, token, commit); !errors.Is(err, ErrResponse) || entries != nil || requests != len(steps) {
		t.Fatalf("snapshot entries=%v requests=%d error=%v", entries, requests, err)
	}
}
