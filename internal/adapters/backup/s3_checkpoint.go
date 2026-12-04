package backup

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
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

var errCheckpointListing = errors.Join(ErrStorage, ports.ErrCheckpointListingIntegrity)

func (s *S3) CheckpointEnd(ctx context.Context) (uint64, error) {
	var end uint64
	err := s.visitCheckpointObjects(ctx, "checkpoints", func(value string) error {
		sequence, err := strconv.ParseUint(value, 10, 63)
		if err != nil || sequence == 0 || strconv.FormatUint(sequence, 10) != value {
			return errCheckpointListing
		}
		end = max(end, sequence)
		return nil
	})
	return end, err
}

func (s *S3) ListHandovers(ctx context.Context) (map[string][]byte, error) {
	objects := make(map[string][]byte)
	err := s.visitCheckpointObjects(ctx, "handover", func(name string) error {
		if _, exists := objects[name]; exists || len(objects) >= 10000 {
			return ErrStorage
		}
		raw, err := s.Get(ctx, "handover/"+name)
		if err != nil || len(raw) > 4096 {
			return ErrStorage
		}
		objects[name] = raw
		return nil
	})
	return objects, err
}

func (s *S3) visitCheckpointObjects(ctx context.Context, collection string, visit func(string) error) error {
	scope, err := ports.ApproveDestination(s.config.Endpoint + "/" + s.config.Bucket)
	if err != nil {
		return ErrStorage
	}
	prefix := s.config.Prefix + "/" + collection + "/"
	continuations := make(map[string]struct{})
	for token := ""; ; {
		page, err := s.listCheckpoints(ctx, scope, collection, token)
		if err != nil {
			return err
		}
		for _, object := range page.Contents {
			value, found := strings.CutPrefix(object.Key, prefix)
			if !found {
				return errCheckpointListing
			}
			if err := visit(value); err != nil {
				return err
			}
		}
		if !*page.IsTruncated {
			return nil
		}
		if ctx.Err() != nil {
			return ErrStorage
		}
		token = page.NextContinuationToken
		if _, seen := continuations[token]; seen {
			return errCheckpointListing
		}
		continuations[token] = struct{}{}
	}
}

type checkpointListing struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	IsTruncated           *bool
	KeyCount              *int
	NextContinuationToken string
	Contents              []struct{ Key string }
}

func (s *S3) listCheckpoints(ctx context.Context, scope ports.ApprovedDestination, collection, token string) (checkpointListing, error) {
	var page checkpointListing
	signed, err := s.presign(ctx, "LIST-"+collection, token)
	if err != nil {
		return page, err
	}
	response, err := s.egress.Do(ctx, scope, ports.BoundedRequest{
		Method: "GET", URL: signed.URL, Header: signed.SignedHeader,
	})
	if err != nil || response.Status != 200 {
		return page, ErrStorage
	}
	decoder := xml.NewDecoder(bytes.NewReader(response.Body))
	// Neither a malformed page nor inconsistent pagination proves absence.
	if decoder.Decode(&page) != nil || !checkpointListingEnded(decoder) || page.IsTruncated == nil ||
		*page.IsTruncated != (page.NextContinuationToken != "") ||
		(page.KeyCount != nil && *page.KeyCount != len(page.Contents)) {
		return page, errCheckpointListing
	}
	return page, nil
}

func checkpointListingEnded(decoder *xml.Decoder) bool {
	for {
		token, err := decoder.Token()
		if err != nil {
			return errors.Is(err, io.EOF)
		}
		switch token := token.(type) {
		case xml.Comment, xml.ProcInst:
		case xml.CharData:
			if len(bytes.TrimSpace(token)) != 0 {
				return false
			}
		default:
			return false
		}
	}
}

func (s *S3) presignCheckpointList(ctx context.Context, credentials aws.Credentials, collection, token string) (*v4.PresignedHTTPRequest, error) {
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
	query.Set("prefix", s.config.Prefix+"/"+collection+"/")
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
