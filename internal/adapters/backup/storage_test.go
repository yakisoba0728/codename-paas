package backup

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type outboundFunc func(ports.BoundedRequest) (ports.BoundedResponse, error)

func (f outboundFunc) Do(_ context.Context, d ports.ApprovedDestination, req ports.BoundedRequest) (ports.BoundedResponse, error) {
	if _, err := d.ResolveURL(req.URL); err != nil {
		return ports.BoundedResponse{}, err
	}
	return f(req)
}

func TestS3ResponseErrorsAndVerification(t *testing.T) {
	var saved []byte
	var status int
	var failure error
	out := outboundFunc(func(req ports.BoundedRequest) (ports.BoundedResponse, error) {
		if failure != nil {
			return ports.BoundedResponse{}, failure
		}
		if status != 0 {
			return ports.BoundedResponse{Status: status}, nil
		}
		if req.Method == "PUT" {
			saved = bytes.Clone(req.Body)
		}
		return ports.BoundedResponse{Status: 200, Body: saved}, nil
	})
	secret := secretvalue.New([]byte("test-key"))
	t.Cleanup(secret.Destroy)
	config := S3Config{
		Endpoint: "https://s3.example.com:8443", Bucket: "backup-bucket", Prefix: "scope", Region: "region",
		AccessKeyID: "explicit", SecretKey: secret,
	}
	client, err := NewS3(out, config)
	must(t, err)
	ctx := t.Context()
	must(t, client.Verify(ctx))
	must(t, client.PutCheckpoint(ctx, 1, []byte{1}))
	got, err := client.GetCheckpoint(ctx, 1)
	must(t, err)
	if !bytes.Equal(got, []byte{1}) {
		t.Fatal("lost object")
	}
	requireError(t, client.PutCheckpoint(ctx, 0, nil), ErrStorage)
	_, err = client.GetCheckpoint(ctx, 0)
	requireError(t, err, ErrStorage)
	requireError(t, client.Put(ctx, "empty", nil), ErrStorage)
	_, err = client.Get(ctx, "../escape")
	requireError(t, err, ErrStorage)
	status = 412
	requireError(t, client.Put(ctx, "existing", []byte{3}), ErrStorage)
	status = 404
	_, err = client.Get(ctx, "missing")
	requireError(t, err, ErrObjectMissing)
	status = 301
	_, err = client.Get(ctx, "redirect")
	requireError(t, err, ErrStorage)
	failure = errors.New("transport detail")
	_, err = client.Get(ctx, "offline")
	requireError(t, err, ErrStorage)
	requireError(t, client.Verify(ctx), ErrStorage)

	config.Endpoint = "http://s3.example.com"
	_, err = NewS3(out, config)
	requireError(t, err, ErrStorage)
	_, err = NewS3(nil, config)
	requireError(t, err, ErrStorage)
}

func TestS3PresignDefaultPortEquivalence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		secret := secretvalue.New([]byte("test-key"))
		t.Cleanup(secret.Destroy)
		var urls []string
		out := outboundFunc(func(req ports.BoundedRequest) (ports.BoundedResponse, error) {
			urls = append(urls, req.URL)
			return ports.BoundedResponse{Status: 200}, nil
		})
		config := S3Config{
			Region: "us-east-1", Bucket: "backup-bucket", Prefix: "scope", AccessKeyID: "test-key", SecretKey: secret,
		}
		for _, endpoint := range []string{"https://s3.example.test", "https://S3.EXAMPLE.TEST.:443"} {
			config.Endpoint = endpoint
			store, err := NewS3(out, config)
			must(t, err)
			must(t, store.Put(t.Context(), "object", []byte("backup")))
			_, err = store.Get(t.Context(), "object")
			must(t, err)
		}
		if len(urls) != 4 || urls[0] != urls[2] || urls[1] != urls[3] {
			t.Fatal("explicit default port changed the signed S3 requests")
		}
	})
}

func TestArchiveDistinguishesOversizedObjectFromStorageFailure(t *testing.T) {
	for _, test := range []struct {
		name     string
		response ports.BoundedResponse
		failure  error
		want     error
	}{
		{"bounded success", ports.BoundedResponse{Status: http.StatusOK}, egress.ErrResponseSize, ErrIntegrity},
		{"oversized success", ports.BoundedResponse{Status: http.StatusOK, Body: make([]byte, ObjectSize+1)}, nil, ErrIntegrity},
		{"oversized failure", ports.BoundedResponse{Status: http.StatusServiceUnavailable}, egress.ErrResponseSize, ErrObjectRead},
		{"missing object", ports.BoundedResponse{Status: http.StatusNotFound}, nil, ErrObjectRead},
	} {
		t.Run(test.name, func(t *testing.T) {
			secret := secretvalue.New([]byte("fixture-key"))
			t.Cleanup(secret.Destroy)
			store, err := NewS3(outboundFunc(func(ports.BoundedRequest) (ports.BoundedResponse, error) {
				return test.response, test.failure
			}), S3Config{
				Endpoint: "https://s3.example.test", Bucket: "backup-bucket",
				Region: "us-east-1", AccessKeyID: "fixture-id", SecretKey: secret,
			})
			must(t, err)
			archive := Archive{objects: store}
			_, err = archive.readObject(t.Context(), "object")
			if !errors.Is(err, test.want) || errors.Is(err, ErrIntegrity) == errors.Is(err, ErrObjectRead) {
				t.Fatalf("readObject returned %v, want %v", err, test.want)
			}
		})
	}
}
