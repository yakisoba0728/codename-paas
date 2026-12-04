//go:build integration && linux

package backup_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/testkit"
)

type outageFixtureObjects struct {
	backup.Objects
	withheld map[string][]byte
}

func (s outageFixtureObjects) Put(ctx context.Context, key string, value []byte) error {
	if strings.Contains(key, "/key-files/") {
		s.withheld[key] = bytes.Clone(value)
		return nil
	}
	return s.Objects.Put(ctx, key, value)
}

// Only the key member is absent from MinIO. The actual manifest and dump GETs
// still authenticate, and publishing the withheld object restores normal reads.
func TestBackupKeyObjectOutageLiveMinIO(t *testing.T) {
	const bucket = "key-outage-bucket"
	ctx, endpoint, accessKey, rawSecret := testkit.S3(t, bucket)
	secret := secretvalue.New([]byte(rawSecret))
	t.Cleanup(secret.Destroy)
	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	out := s3LiveEgress{t: t, client: client, fixtureURL: endpoint,
		wantHost: "s3.example.test", wantDial: "s3.example.test:443", allowMissingKeyFiles: true}
	store, err := backup.NewS3(out, backup.S3Config{Endpoint: "https://s3.example.test", Region: "us-east-1",
		Bucket: bucket, Prefix: "key-outage", AccessKeyID: accessKey, SecretKey: secret})
	must(t, err)
	objects := outageFixtureObjects{Objects: store, withheld: make(map[string][]byte)}
	archive, err := backup.NewArchive(objects, privateDir(t), 8*backup.ObjectSize)
	must(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	public, sign := newSigningKey(t)
	created, err := archive.CreateForOrganizationWithKeyFiles(ctx, outageFixtureDump{}, installation, installation, now,
		recipient, sign, func(context.Context) (backup.KeyFiles, error) {
			return backup.KeyFiles{Wrapped: []byte("{}"), Recipients: []byte("{}")}, nil
		})
	must(t, err)
	if len(objects.withheld) != 1 {
		t.Fatalf("withheld key objects = %d, want 1", len(objects.withheld))
	}
	manifest, err := archive.LoadManifest(ctx, created.Digest, installation, public, identity)
	must(t, err)
	_, err = archive.VerifiedKeyFiles(ctx, manifest, installation, public, identity)
	requireError(t, err, backup.ErrObjectMissing)
	requireError(t, err, backup.ErrObjectRead)
	requireError(t, archive.Verify(ctx, manifest, installation, public, identity), backup.ErrObjectRead)
	err = archive.RestoreWithKeyFiles(ctx, manifest, installation, public, identity, outageFixtureRestore{t},
		func(context.Context, backup.KeyFiles) error {
			t.Error("published key files despite failed MinIO GET")
			return nil
		})
	requireError(t, err, backup.ErrObjectRead)
	for key, value := range objects.withheld {
		must(t, store.Put(ctx, key, value))
	}
	must(t, archive.Verify(ctx, manifest, installation, public, identity))
	_, err = archive.VerifiedKeyFiles(ctx, manifest, installation, public, identity)
	must(t, err)
}

type outageFixtureDump struct{}

func (outageFixtureDump) Dump(_ context.Context, writer io.Writer) error {
	_, err := io.WriteString(writer, "fixture dump")
	return err
}

type outageFixtureRestore struct{ t *testing.T }

func (r outageFixtureRestore) Restore(context.Context, io.Reader) error {
	r.t.Error("applied dump despite failed MinIO GET")
	return nil
}
