package egress

import (
	"net/http"
	"net/url"
	"testing"
)

func TestRegistryRedirectRequiresApprovedOriginAndRepository(t *testing.T) {
	const root = "https://registry.example:5050/v2/team/image/"
	origin, err := url.Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	first, err := http.NewRequestWithContext(t.Context(), http.MethodGet, root+"manifests/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	first.Header.Set("Authorization", "Bearer fixture")
	for _, test := range []struct {
		name, target string
		allowed      bool
	}{
		{"same-origin", root + "blobs/fixture", true},
		{"other-port", "https://registry.example:5051/v2/team/image/blobs/fixture", false},
		{"other-scheme", "http://registry.example:5050/v2/team/image/blobs/fixture", false},
		{"other-host", "https://other.example:5050/v2/team/image/blobs/fixture", false},
		{"other-repository", "https://registry.example:5050/v2/team/other/blobs/fixture", false},
		{"path-escape", root + "../other/blobs/fixture", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			next, err := http.NewRequestWithContext(t.Context(), http.MethodGet, test.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			next.Header = first.Header.Clone()
			err = registryRedirect(*origin)(next, []*http.Request{first})
			if (err == nil) != test.allowed || (next.Header.Get("Authorization") != "") != test.allowed {
				t.Fatal("registry redirect authorization did not match its scope")
			}
		})
	}
}
