package backup

import (
	"context"
	"encoding/xml"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func (s *S3) VerifyCheckpointWrites(ctx context.Context) error {
	_, err := s.verifyCheckpointProbe(ctx)
	return err
}

func (s *S3) verifyCheckpointProbe(ctx context.Context) (string, error) {
	key, err := s.verifyProbe(ctx)
	if err != nil {
		return "", err
	}
	if err := s.Put(ctx, key, []byte("checkpoint overwrite probe")); !errors.Is(err, ErrObjectConflict) {
		return "", ErrStorage
	}
	return key, nil
}

func (s *S3) VerifyCheckpointAccess(ctx context.Context) (deleteAllowed bool, err error) {
	key, err := s.verifyCheckpointProbe(ctx)
	if err != nil {
		return false, err
	}
	_, err = s.request(ctx, "DELETE", key, nil)
	if errors.Is(err, errDeleteDenied) {
		return false, nil
	}
	return err == nil, err
}

func (s *S3) CheckpointEnd(ctx context.Context) (uint64, error) {
	scope, err := ports.ApproveDestination(s.config.Endpoint + "/" + s.config.Bucket)
	if err != nil {
		return 0, ErrStorage
	}
	prefix := s.config.Prefix + "/checkpoints/"
	var end uint64
	for token := ""; ; {
		page, err := s.listCheckpoints(ctx, scope, token)
		if err != nil {
			return 0, err
		}
		for _, object := range page.Contents {
			value, found := strings.CutPrefix(object.Key, prefix)
			sequence, err := strconv.ParseUint(value, 10, 63)
			if !found || err != nil || sequence == 0 || strconv.FormatUint(sequence, 10) != value {
				return 0, ErrStorage
			}
			end = max(end, sequence)
		}
		if !page.IsTruncated {
			return end, nil
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token || ctx.Err() != nil {
			return 0, ErrStorage
		}
		token = page.NextContinuationToken
	}
}

type checkpointListing struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	IsTruncated           bool
	NextContinuationToken string
	Contents              []struct{ Key string }
}

func (s *S3) listCheckpoints(ctx context.Context, scope ports.ApprovedDestination, token string) (checkpointListing, error) {
	var page checkpointListing
	signed, err := s.presign(ctx, "LIST", token)
	if err != nil {
		return page, err
	}
	response, err := s.egress.Do(ctx, scope, ports.BoundedRequest{
		Method: "GET", URL: signed.URL, Header: signed.SignedHeader,
	})
	if err != nil || response.Status != 200 || xml.Unmarshal(response.Body, &page) != nil {
		return page, ErrStorage
	}
	return page, nil
}

func (s *S3) presignCheckpointList(ctx context.Context, credentials aws.Credentials, token string) (*v4.PresignedHTTPRequest, error) {
	endpoint := s.config.Endpoint + "/" + s.config.Bucket
	scope, err := ports.ApproveDestination(endpoint)
	if err != nil {
		return nil, ErrStorage
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return nil, ErrStorage
	}
	query := target.Query()
	query.Set("list-type", "2")
	query.Set("prefix", s.config.Prefix+"/checkpoints/")
	query.Set("X-Amz-Expires", "60")
	if token != "" {
		query.Set("continuation-token", token)
	}
	target.RawQuery = query.Encode()
	request, err := egress.RequestForSigning(ctx, scope, ports.BoundedRequest{Method: "GET", URL: target.String()})
	if err != nil {
		return nil, ErrStorage
	}
	url, headers, err := v4.NewSigner().PresignHTTP(ctx, credentials, request, "UNSIGNED-PAYLOAD", "s3", s.config.Region, time.Now(),
		func(options *v4.SignerOptions) { options.DisableURIPathEscaping = true })
	if err != nil {
		return nil, ErrStorage
	}
	return &v4.PresignedHTTPRequest{URL: url, Method: "GET", SignedHeader: headers}, nil
}
