package github

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestCheckoutRejectsOptionLikeBranchBeforeProviderCall(t *testing.T) {
	called := false
	client := New(func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
		called = true
		return 400, nil, nil, nil
	})
	jwt := secretvalue.New([]byte("fixture.jwt"))
	defer jwt.Destroy()
	source := Source{InstallationID: 2, RepositoryID: 3, Branch: "--upload-pack"}
	err := client.Checkout(t.Context(), source, jwt, strings.Repeat("a", 40), ".", t.TempDir())
	if !errors.Is(err, ErrInput) || called {
		t.Fatalf("invalid branch reached provider or missed ErrInput: called=%v, err=%v", called, err)
	}
}
