package backup_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type s3MockEgress struct {
	server *httptest.Server
	t      *testing.T
}

func (e s3MockEgress) Do(ctx context.Context, scope ports.ApprovedDestination, input ports.BoundedRequest) (ports.BoundedResponse, error) {
	e.t.Helper()
	url, err := scope.ResolveURL(input.URL)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	if input.FollowRedirects || url.Host != "s3.example.test:8443" {
		e.t.Error("S3 request escaped the authorized origin")
	}
	request, err := http.NewRequestWithContext(ctx, input.Method, e.server.URL+url.RequestURI(), bytes.NewReader(input.Body))
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	request.Header = http.Header(input.Header).Clone()
	response, err := e.server.Client().Do(request)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return ports.BoundedResponse{Status: response.StatusCode, Body: body}, err
}

func newS3Mock(t *testing.T) *httptest.Server {
	objects := memoryObjects{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if !strings.HasPrefix(query.Get("X-Amz-Credential"), "scoped-key/") || query.Get("X-Amz-Signature") == "" ||
			query.Get("X-Amz-Security-Token") != "test-session" || !strings.HasPrefix(r.URL.Path, "/backup-bucket/installation/") {
			t.Error("missing explicit path-style SigV4 credentials")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodPut:
			writeS3Object(t, w, r, objects)
		case http.MethodGet:
			body, exists := objects[r.URL.Path]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if _, err := w.Write(body); err != nil {
				t.Error(err)
			}
		default:
			t.Error("unexpected S3 operation")
		}
	}))
}

func writeS3Object(t *testing.T, w http.ResponseWriter, r *http.Request, objects memoryObjects) {
	t.Helper()
	if r.Header.Get("If-None-Match") != "*" || !strings.Contains(r.URL.Query().Get("X-Amz-SignedHeaders"), "if-none-match") {
		t.Error("conditional write is not signed")
	}
	if _, exists := objects[r.URL.Path]; exists {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	objects[r.URL.Path] = body
}

func TestS3ScopedImmutableObjects(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient")
	t.Setenv("AWS_PROFILE", "missing")
	server := newS3Mock(t)
	defer server.Close()
	secret, session := secretvalue.New([]byte("test-secret")), secretvalue.New([]byte("test-session"))
	defer secret.Destroy()
	defer session.Destroy()
	config := backup.S3Config{
		Endpoint: "https://s3.example.test:8443", Region: "test-region", Bucket: "backup-bucket", Prefix: "installation",
		AccessKeyID: "scoped-key", SecretKey: secret, SessionToken: session,
	}
	client, err := backup.NewS3(s3MockEgress{server, t}, config)
	must(t, err)
	ctx := t.Context()
	must(t, client.Verify(ctx))
	key, sign := newSigningKey(t)
	genesis, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	for range 2 {
		_, err = recovery.Replicate(ctx, client, installation, recovery.Head{}, genesis.Head, []recovery.Checkpoint{genesis}, key)
		must(t, err)
	}
	if err := client.PutCheckpoint(ctx, 1, []byte("replacement")); err == nil {
		t.Fatal("checkpoint overwrite succeeded")
	}
	got, err := recovery.ReadSuffix(ctx, client, installation, recovery.Head{}, genesis.Head, key)
	must(t, err)
	if len(got) != 1 || got[0].Head != genesis.Head {
		t.Fatal("stored checkpoint differs")
	}
	if _, err := client.Get(ctx, "../outside"); err == nil {
		t.Fatal("traversal escaped S3 key prefix")
	}
	config.Bucket = "checkpoint-bucket"
	checkpoints, err := backup.NewS3(s3MockEgress{server, t}, config)
	must(t, err)
	if client.SeparateFrom(checkpoints) {
		t.Fatal("checkpoint credentials can also access backup")
	}
	config.AccessKeyID = "checkpoint-only"
	checkpoints, err = backup.NewS3(s3MockEgress{server, t}, config)
	must(t, err)
	if !client.SeparateFrom(checkpoints) {
		t.Fatal("separate bucket and credentials rejected")
	}
}
