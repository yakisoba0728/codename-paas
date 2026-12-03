package bootstrap

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/ports"
)

type backupProbeEgress func(ports.ApprovedDestination, ports.BoundedRequest) (ports.BoundedResponse, error)

func (e backupProbeEgress) Do(_ context.Context, scope ports.ApprovedDestination, req ports.BoundedRequest) (ports.BoundedResponse, error) {
	return e(scope, req)
}

func TestBackupDestinationProbeUsesApprovedS3Scope(t *testing.T) {
	for _, prefix := range []string{"", "installation/backup"} {
		endpoint, bucket := "https://s3.example.test", "backup-bucket"
		want := "/" + bucket + "/"
		if prefix != "" {
			want += prefix + "/"
		}
		var object []byte
		var methods []string
		outbound := backupProbeEgress(func(scope ports.ApprovedDestination, req ports.BoundedRequest) (ports.BoundedResponse, error) {
			methods = append(methods, req.Method)
			resolved, err := scope.ResolveURL(req.URL)
			if err != nil || !strings.HasPrefix(resolved.Path, want+"probes/") || req.FollowRedirects {
				t.Fatal("probe exceeded the approved S3 destination")
			}
			if req.Method == "PUT" {
				object = bytes.Clone(req.Body)
			}
			return ports.BoundedResponse{Status: 200, Body: object}, nil
		})
		input := []byte(`{"region":"us-east-1","access_key_id":"test-access-id","secret_key":"test-secret"}`)
		grant := postgres.BackupProbeGrant{Endpoint: endpoint, Bucket: bucket, Prefix: prefix}
		if err := verifyBackupStorage(t.Context(), outbound, grant, input); err != nil {
			t.Fatal(err)
		}
		if strings.Join(methods, ",") != "PUT,GET" {
			t.Fatalf("wrong probe methods: %v", methods)
		}
	}
}
