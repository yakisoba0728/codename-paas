//go:build integration

package backup_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

type s3LiveEgress struct {
	t          *testing.T
	client     *http.Client
	fixtureURL string
	wantHost   string
	wantDial   string
}

func (e s3LiveEgress) Do(ctx context.Context, scope ports.ApprovedDestination, input ports.BoundedRequest) (ports.BoundedResponse, error) {
	e.t.Helper()
	canonical, err := scope.ResolveURL(input.URL)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	if canonical.String() != input.URL || canonical.Host != e.wantHost || scope.Address() != e.wantDial {
		e.t.Fatal("signed URL, normalized authority or dial endpoint differs")
	}
	// Route the fixture over loopback while preserving the signed wire authority.
	req, err := http.NewRequestWithContext(ctx, input.Method, e.fixtureURL+canonical.RequestURI(), bytes.NewReader(input.Body))
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	req.Host = canonical.Host
	req.Header = http.Header(input.Header).Clone()
	res, err := e.client.Do(req)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, backup.ObjectSize+1))
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPreconditionFailed {
		e.t.Errorf("S3 returned HTTP %d for %s with Host %s", res.StatusCode, input.Method, req.Host)
	}
	return ports.BoundedResponse{Status: res.StatusCode, Body: body}, err
}

func TestS3LiveSigV4Authority(t *testing.T) {
	ctx, fixtureURL, accessKey, secretKey := testkit.S3(t)
	const bucket = "backup-bucket"
	const region = "us-east-1"
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	setup := s3.New(s3.Options{
		Region: region, BaseEndpoint: aws.String(fixtureURL), UsePathStyle: true, HTTPClient: httpClient,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: accessKey, SecretAccessKey: secretKey}, nil
		}),
	})
	_, err := setup.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	must(t, err)
	secret := secretvalue.New([]byte(secretKey))
	t.Cleanup(secret.Destroy)
	for _, tc := range []struct{ name, endpoint, host, dial string }{
		{"implicit-443", "https://s3.example.test", "s3.example.test", "s3.example.test:443"},
		{"explicit-443", "https://S3.EXAMPLE.TEST.:443", "s3.example.test", "s3.example.test:443"},
		{"nondefault", "https://s3.example.test:9000", "s3.example.test:9000", "s3.example.test:9000"},
		{"ipv6-443", "https://[2606:4700:4700::1111]:443", "[2606:4700:4700::1111]", "[2606:4700:4700::1111]:443"},
		{"ipv6-nondefault", "https://[2606:4700:4700::1111]:9000", "[2606:4700:4700::1111]:9000", "[2606:4700:4700::1111]:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := s3LiveEgress{t: t, client: httpClient, fixtureURL: fixtureURL, wantHost: tc.host, wantDial: tc.dial}
			store, err := backup.NewS3(out, backup.S3Config{
				Endpoint: tc.endpoint, Region: region, Bucket: bucket, Prefix: tc.name,
				AccessKeyID: accessKey, SecretKey: secret,
			})
			must(t, err)
			must(t, store.Verify(ctx))
			t.Logf("SigV4 PUT/GET accepted with Host %s and dial authority %s", tc.host, tc.dial)
		})
	}
}
