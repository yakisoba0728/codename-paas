//go:build integration

package providers_test

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestProviderRedirectRejection(t *testing.T) {
	for _, provider := range []struct {
		host, entry, method string
	}{
		{host: cfHost, entry: zonePath, method: http.MethodGet},
		{host: tsHost, entry: oauthPath, method: http.MethodPost},
	} {
		t.Run(provider.host, func(t *testing.T) {
			var followed atomic.Int32
			out := localHTTPS(t, provider.host, provider.host, true, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != provider.method || r.URL.RequestURI() != provider.entry {
					followed.Add(1)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				// A GET to this same-origin child can pass egress's normal redirect rules.
				w.Header().Set("Location", provider.entry+"/capture")
				w.WriteHeader(http.StatusTemporaryRedirect)
			})
			var err error
			if provider.host == cfHost {
				_, err = newCloudflare(t, out).DNS().CheckAccess(t.Context(), account, zone)
			} else {
				_, err = newTailscale(t, out).CheckAccess(t.Context(), account, tags)
			}
			assertFailure(t, err, http.StatusTemporaryRedirect, false, false, 0)
			if followed.Load() != 0 {
				t.Fatal("provider credentials reached the redirect target")
			}
		})
	}
}

func TestProviderTLSRejection(t *testing.T) {
	for _, host := range []string{cfHost, tsHost} {
		for _, fault := range []string{"unknown-ca", "wrong-hostname"} {
			t.Run(host+"/"+fault, func(t *testing.T) {
				name := host
				if fault == "wrong-hostname" {
					name = "mismatch.example.test"
				}
				var requests atomic.Int32
				out := localHTTPS(t, host, name, fault == "wrong-hostname", func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.WriteHeader(http.StatusForbidden)
				})
				var err error
				if host == cfHost {
					_, err = newCloudflare(t, out).DNS().CheckAccess(t.Context(), account, zone)
				} else {
					_, err = newTailscale(t, out).CheckAccess(t.Context(), account, tags)
				}
				if !errors.Is(err, errcode.PROVIDER002) || requests.Load() != 0 {
					t.Fatal("provider TLS rejection happened after an HTTP request reached the server")
				}
				assertFailure(t, err, 0, true, false, 0)
			})
		}
	}
}
