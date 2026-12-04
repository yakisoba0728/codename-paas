package backup

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

func checkpointStorage(t *testing.T, outbound outboundFunc) *S3 {
	t.Helper()
	secret := secretvalue.New([]byte("checkpoint-test-key"))
	t.Cleanup(secret.Destroy)
	store, err := NewS3(outbound, S3Config{
		Endpoint: "https://s3.example.test", Bucket: "checkpoint", Region: "us-east-1", Prefix: "scope",
		AccessKeyID: "worker", SecretKey: secret,
	})
	must(t, err)
	return store
}

func TestCheckpointEndUsesNumericTailAndScopedPagination(t *testing.T) {
	list := func(content string) []byte {
		return []byte("<ListBucketResult>" + content + "</ListBucketResult>")
	}
	first := list("<IsTruncated>true</IsTruncated><KeyCount>1</KeyCount><NextContinuationToken>next</NextContinuationToken>" +
		"<Contents><Key>scope/checkpoints/10</Key></Contents>")
	last := list("<IsTruncated>false</IsTruncated><KeyCount>1</KeyCount><Contents><Key>scope/checkpoints/9</Key></Contents>")
	for _, test := range []struct {
		name      string
		first     []byte
		second    []byte
		status    int
		wantError error
	}{
		{"two pages", first, last, 200, nil},
		{"unexpected prefix", list("<IsTruncated>false</IsTruncated><Contents><Key>other/checkpoints/9</Key></Contents>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"noncanonical sequence", list("<IsTruncated>false</IsTruncated><Contents><Key>scope/checkpoints/09</Key></Contents>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"missing completion marker", list(""), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"contradictory continuation", list("<IsTruncated>false</IsTruncated><NextContinuationToken>next</NextContinuationToken>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"inconsistent key count", list("<IsTruncated>false</IsTruncated><KeyCount>1</KeyCount>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"missing continuation", list("<IsTruncated>true</IsTruncated>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"repeated continuation", first, first, 200, ports.ErrCheckpointListingIntegrity},
		{"unrelated response", []byte("<NoSuchBucket/>"), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"extra root", append(bytes.Clone(first), last...), nil, 200, ports.ErrCheckpointListingIntegrity},
		{"denied listing", nil, nil, 403, ErrStorage},
	} {
		t.Run(test.name, func(t *testing.T) {
			outbound := outboundFunc(func(request ports.BoundedRequest) (ports.BoundedResponse, error) {
				target, err := url.Parse(request.URL)
				must(t, err)
				query := target.Query()
				if target.Path != "/checkpoint" || query.Get("prefix") != "scope/checkpoints/" ||
					query.Get("X-Amz-Signature") == "" || query.Get("list-type") != "2" || request.Method != "GET" {
					t.Fatal("checkpoint listing was not signed for its approved bucket and prefix")
				}
				body := test.first
				if query.Get("continuation-token") == "next" {
					body = test.second
				}
				return ports.BoundedResponse{Status: test.status, Body: body}, nil
			})
			end, err := checkpointStorage(t, outbound).CheckpointEnd(t.Context())
			requireError(t, err, test.wantError)
			if errors.Is(test.wantError, ErrStorage) && errors.Is(err, ports.ErrCheckpointListingIntegrity) {
				t.Fatal("an unavailable listing was treated as an integrity failure")
			}
			if test.wantError == nil && end != 10 {
				t.Fatalf("checkpoint end %d, want 10", end)
			}
		})
	}
}

func TestCheckpointAccessChecksDeleteOnProbeOnly(t *testing.T) {
	for _, test := range []struct {
		name               string
		status             int
		allowed            bool
		ignoresConditional bool
		wantError          error
	}{
		{"delete allowed", 204, true, false, nil},
		{"delete denied", 403, false, false, nil},
		{"unexpected response", 405, false, false, ErrStorage},
		{"conditional writes ignored", 204, false, true, ErrStorage},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stored []byte
			var probe string
			outbound := outboundFunc(func(request ports.BoundedRequest) (ports.BoundedResponse, error) {
				target, err := url.Parse(request.URL)
				must(t, err)
				switch request.Method {
				case "PUT":
					if target.Path == probe && !test.ignoresConditional {
						return ports.BoundedResponse{Status: 412}, nil
					}
					probe = target.Path
					stored = bytes.Clone(request.Body)
				case "DELETE":
					if target.Path != probe || !strings.HasPrefix(target.Path, "/checkpoint/scope/probes/") {
						t.Fatal("privilege check attempted deletion outside the probe")
					}
					return ports.BoundedResponse{Status: test.status}, nil
				}
				return ports.BoundedResponse{Status: 200, Body: stored}, nil
			})
			allowed, err := checkpointStorage(t, outbound).VerifyCheckpointAccess(t.Context())
			requireError(t, err, test.wantError)
			if allowed != test.allowed {
				t.Fatalf("delete permission %t, want %t", allowed, test.allowed)
			}
		})
	}
}
