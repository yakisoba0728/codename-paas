package ociregistry

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRegistryExistenceVerifiesBytesWhenDigestHeaderIsAbsent(t *testing.T) {
	const repository = "registry.example.test/team/app"
	const manifest = `{"schemaVersion":2,"config":{},"layers":[]}`
	digest := sha256.Sum256([]byte(manifest))
	address := "https://registry.example.test/v2/team/app/manifests/" + digestText(digest)
	for _, check := range []struct {
		name  string
		code  int
		body  string
		found bool
		want  error
	}{
		{"verified", http.StatusOK, manifest, true, nil},
		{"disappeared", http.StatusNotFound, "", false, nil},
		{"different bytes", http.StatusOK, `{"schemaVersion":2,"layers":[],"config":{}}`, false, ErrManifest},
	} {
		t.Run(check.name, func(t *testing.T) {
			var methods []string
			client, err := New("https://registry.example.test", "team/app", func(_ context.Context, scope, method, target string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
				methods = append(methods, method)
				if target != address || scope != address {
					t.Errorf("registry request scope=%q target=%q, want %q", scope, target, address)
				}
				if method == http.MethodHead {
					return http.StatusOK, nil, nil, nil
				}
				return check.code, map[string][]string{"Content-Type": {ociManifest}}, []byte(check.body), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			present, err := client.Exists(t.Context(), PinnedImage{Repository: repository, Digest: digest}, secretvalue.Value{})
			if !errors.Is(err, check.want) || present != check.found || len(methods) != 2 ||
				methods[0] != http.MethodHead || methods[1] != http.MethodGet {
				t.Fatalf("registry presence=%v requests=%v error=%v", present, methods, err)
			}
		})
	}
}

func TestRegistryUploadLocationMustStayOnTheApprovedPath(t *testing.T) {
	const base = "https://registry.example.test/v2/team/app/blobs/uploads/"
	for _, check := range []struct {
		name    string
		headers []string
	}{
		{"missing", nil},
		{"ambiguous", []string{"current", "other"}},
		{"other origin", []string{"https://other.example.test/v2/team/app/blobs/uploads/current"}},
		{"other repository", []string{"/v2/team/other/blobs/uploads/current"}},
		{"unapproved query", []string{"current?next=other"}},
	} {
		t.Run(check.name, func(t *testing.T) {
			location, err := uploadLocation(base, response{status: http.StatusAccepted, header: map[string][]string{"Location": check.headers}})
			if !errors.Is(err, ErrReference) || location != nil {
				t.Fatalf("upload location=%v error=%v, want reference denial", location, err)
			}
		})
	}
}

func TestRegistryReferrerFallbackVerifiesTheDescriptorSizeAndPinnedBytes(t *testing.T) {
	const origin = "https://registry.example.test"
	const repository = "team/app"
	const artifactType = "application/vnd.example.approval+json"
	const manifest = `{"schemaVersion":2,"config":{},"layers":[]}`
	subject := work.Digest{1}
	referrer := sha256.Sum256([]byte(manifest))
	base := origin + "/v2/" + repository
	for _, size := range []int{len(manifest), len(manifest) + 1} {
		addresses := []string{base + "/referrers/" + digestText(subject), base + "/manifests/sha256-" + subject.String(),
			base + "/manifests/" + digestText(referrer)}
		var requests int
		client, err := New(origin, repository, func(_ context.Context, scope, method, address string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
			step := requests
			requests++
			if step >= len(addresses) || address != addresses[step] || scope != address || method != http.MethodGet {
				t.Errorf("referrer request %d: method=%q scope=%q target=%q", step, method, scope, address)
				return 0, nil, nil, ErrReference
			}
			switch step {
			case 0:
				return http.StatusNotFound, nil, nil, nil
			case 1:
				index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"artifactType":%q,"mediaType":%q,"digest":%q,"size":%d}]}`,
					ociIndex, artifactType, ociManifest, digestText(referrer), size)
				return http.StatusOK, map[string][]string{"Content-Type": {ociIndex}}, []byte(index), nil
			default:
				return http.StatusOK, map[string][]string{"Content-Type": {ociManifest}}, []byte(manifest), nil
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		body, err := client.ReadReferrerManifest(t.Context(), subject, artifactType, secretvalue.Value{})
		if size == len(manifest) {
			if err != nil || string(body) != manifest {
				t.Fatalf("referrer verification error=%v", err)
			}
		} else if !errors.Is(err, ErrManifest) || body != nil {
			t.Fatalf("incorrect descriptor size accepted: body bytes=%d error=%v", len(body), err)
		}
		if requests != len(addresses) {
			t.Fatalf("requests=%d, want %d", requests, len(addresses))
		}
	}
}

type rejectedBlob struct {
	name    string
	status  int
	headers map[string][]string
	content string
	methods []string
	want    error
}

func TestRegistryBlobPublicationStopsOnUnverifiedContent(t *testing.T) {
	for _, check := range []rejectedBlob{
		{"mismatched existing blob", http.StatusOK, map[string][]string{digestHeader: {digestText(work.Digest{2})}}, "", []string{http.MethodHead}, ErrManifest},
		{"unreadable existing blob", http.StatusServiceUnavailable, nil, "", []string{http.MethodHead}, ErrManifest},
		{"wrong local bytes", http.StatusNotFound, nil, "replaced", []string{http.MethodHead, http.MethodPost, http.MethodPatch}, ErrManifest},
		{"incomplete local bytes", http.StatusNotFound, nil, "short", []string{http.MethodHead, http.MethodPost}, io.ErrUnexpectedEOF},
	} {
		t.Run(check.name, func(t *testing.T) { verifyRejectedBlob(t, check) })
	}
}

func verifyRejectedBlob(t *testing.T, check rejectedBlob) {
	t.Helper()
	const origin = "https://registry.example.test"
	const repository = "team/app"
	digest := digestText(sha256.Sum256([]byte("expected")))
	var methods []string
	client, err := New(origin, repository, func(_ context.Context, _, method, address string, _ map[string][]string, _ []byte) (int, map[string][]string, []byte, error) {
		methods = append(methods, method)
		if method == http.MethodHead {
			if address != origin+"/v2/"+repository+"/blobs/"+digest {
				t.Errorf("checked the wrong blob digest: %s", address)
			}
			return check.status, check.headers, nil, nil
		}
		return http.StatusAccepted, map[string][]string{"Location": {"pending"}}, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func(id work.Digest, size int64) (io.Reader, error) {
		if check.content == "" || digestText(id) != digest || size != 8 {
			t.Errorf("unapproved content read: id=%s size=%d", id, size)
		}
		return strings.NewReader(check.content), nil
	}
	err = client.publishBlob(t.Context(), manifestBlob{Digest: digest, Size: 8}, open, secretvalue.Value{})
	if !errors.Is(err, check.want) || !slices.Equal(methods, check.methods) {
		t.Fatalf("blob publication methods=%v error=%v, want methods=%v error=%v", methods, err, check.methods, check.want)
	}
}
